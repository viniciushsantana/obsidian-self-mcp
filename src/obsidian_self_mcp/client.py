"""Async CouchDB client for Obsidian vault operations."""

import base64
import time
import urllib.parse
from collections import defaultdict

import httpx

from .config import Config
from .encryption import (
    E2EEHandler,
    EncryptionError,
    detect_encryption_version,
    fetch_pbkdf2_salt,
    validate_no_encryption,
)
from .models import BacklinkInfo, FolderInfo, NoteContent, NoteMetadata, SearchResult
from .utils import (
    encode_doc_id,
    extract_frontmatter,
    extract_tags,
    extract_wikilinks,
    generate_chunk_id,
    generate_encrypted_chunk_id,
    normalize_doc_id,
    set_frontmatter,
)

CHUNK_SIZE = 10000  # ~10KB chunks for binary
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".pdf",
    ".mp3", ".mp4", ".wav", ".zip", ".tar", ".gz",
}


class ObsidianVaultClient:
    """Async client for reading/writing Obsidian vault docs in CouchDB."""

    def __init__(self, config: Config | None = None):
        self.config = config or Config()
        self._client: httpx.AsyncClient | None = None
        self._e2ee: E2EEHandler | None = None
        self._e2ee_initialized = False
        self._doc_cache: dict[str, dict] | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.config.db_url,
                auth=(self.config.couch_user, self.config.couch_pass),
                headers={"Content-Type": "application/json"},
                timeout=30.0,
            )
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    async def _get_e2ee(self) -> E2EEHandler | None:
        """Lazily initialize E2EE handler from config passphrase."""
        if self._e2ee_initialized:
            return self._e2ee
        self._e2ee_initialized = True
        if not self.config.passphrase:
            return None
        client = await self._get_client()
        salt = await fetch_pbkdf2_salt(client)
        self._e2ee = E2EEHandler(
            passphrase=self.config.passphrase, pbkdf2_salt=salt
        )
        return self._e2ee

    # ── Low-level helpers ──────────────────────────────────────────

    async def _get_doc(self, path: str) -> dict | None:
        """Fetch a doc by vault path.

        For encrypted vaults, uses a lazily-built cache (populated from
        ``_get_all_file_docs``) keyed by ``path.lower()``.  For non-encrypted
        vaults, falls back to direct CouchDB lookup by ID.
        """
        e2ee = await self._get_e2ee()

        if e2ee:
            # Use cache for encrypted vaults (paths are inside encrypted metadata)
            if self._doc_cache is None:
                all_docs = await self._get_all_file_docs()
                self._doc_cache = {}
                for doc in all_docs:
                    doc_path = doc.get("path", "")
                    if doc_path:
                        self._doc_cache[doc_path.lower()] = doc
            return self._doc_cache.get(path.strip("/").lower())

        # Non-encrypted: direct lookup by CouchDB doc ID
        client = await self._get_client()
        doc_id = normalize_doc_id(path)

        # Try normalized ID first (handles '_' prefix → '/_' automatically)
        resp = await client.get(f"/{encode_doc_id(doc_id)}")
        if resp.status_code == 200:
            return resp.json()

        # Try alternate convention (with/without leading slash)
        alt_id = "/" + doc_id if not doc_id.startswith("/") else doc_id[1:]
        resp = await client.get(f"/{encode_doc_id(alt_id)}")
        if resp.status_code == 200:
            return resp.json()

        return None

    async def _fetch_chunks(self, chunk_ids: list[str]) -> dict[str, str]:
        """Batch-fetch chunks via POST _all_docs. Returns {chunk_id: data}.

        When E2EE is active, encrypted chunk data is decrypted transparently.
        """
        if not chunk_ids:
            return {}
        client = await self._get_client()
        e2ee = await self._get_e2ee()
        resp = await client.post(
            "/_all_docs",
            json={"keys": chunk_ids},
            params={"include_docs": "true"},
        )
        resp.raise_for_status()
        result = {}
        for row in resp.json().get("rows", []):
            doc = row.get("doc")
            if not doc or "data" not in doc:
                continue
            data = doc["data"]
            if e2ee:
                if e2ee.is_encrypted_chunk(doc) and doc.get("e_"):
                    version = detect_encryption_version(data)
                    if version == "hkdf":
                        data = e2ee.decrypt_chunk(data)
                    elif version in ("pre_hkdf", "v1_json"):
                        data = e2ee.decrypt_chunk_legacy(data)
                    elif version == "v3":
                        raise EncryptionError(
                            "V3 encryption not supported"
                        )
            else:
                validate_no_encryption(doc)
            result[row["id"]] = data
        return result

    async def _get_all_file_docs(self) -> list[dict]:
        """Fetch all file docs (skip chunks, design docs, index docs).

        When E2EE is active, obfuscated ``f:`` docs have their encrypted
        metadata decrypted and written back onto the doc dict in-place so
        downstream code works unchanged.
        """
        client = await self._get_client()
        e2ee = await self._get_e2ee()
        docs = []

        def _process_doc(doc: dict) -> bool:
            """Process a single doc row. Returns True if it should be kept."""
            doc_id = doc.get("_id", "")
            if doc_id == "syncinfo":
                return False

            if e2ee:
                if e2ee.is_obfuscated_entry(doc):
                    # Decrypt metadata from path field
                    path_field = doc.get("path", "")
                    if isinstance(path_field, str) and path_field.startswith("/\\:"):
                        meta = e2ee.decrypt_metadata(path_field)
                        doc["path"] = meta.get("path", "")
                        doc["mtime"] = meta.get("mtime", 0)
                        doc["ctime"] = meta.get("ctime", 0)
                        doc["size"] = meta.get("size", 0)
                        doc["children"] = meta.get("children", [])
                        return True
                    elif isinstance(path_field, str) and path_field.startswith("%") and len(path_field) > 64:
                        # Legacy V1 obfuscated path — skip
                        return False
                    return True
                else:
                    # Non-f: doc in encrypted vault
                    if doc.get("type") in ("plain", "newnote") and "children" in doc:
                        e2ee.validate_file_doc(doc)
                    return False
            else:
                if doc.get("type") in ("plain", "newnote") and "children" in doc:
                    validate_no_encryption(doc)
                    return True
                return False

        # Range 1: docs before "h:" (chunk prefix) — includes f: docs
        resp = await client.get(
            "/_all_docs",
            params={
                "include_docs": "true",
                "endkey": '"h:"',
                "inclusive_end": "false",
            },
        )
        resp.raise_for_status()
        for row in resp.json().get("rows", []):
            doc = row.get("doc", {})
            if _process_doc(doc):
                docs.append(doc)

        # Range 2: docs after "h:~" (after all chunks)
        resp = await client.get(
            "/_all_docs",
            params={
                "include_docs": "true",
                "startkey": '"h:~"',
            },
        )
        resp.raise_for_status()
        for row in resp.json().get("rows", []):
            doc = row.get("doc", {})
            if _process_doc(doc):
                docs.append(doc)

        return docs

    # ── Read operations ────────────────────────────────────────────

    async def list_notes(
        self, folder: str | None = None, limit: int = 50, skip: int = 0
    ) -> list[NoteMetadata]:
        """List notes, optionally filtered by folder prefix."""
        all_docs = await self._get_all_file_docs()

        if folder:
            folder_lower = folder.strip("/").lower() + "/"
            all_docs = [
                d for d in all_docs
                if d.get("path", d.get("_id", "")).lower().lstrip("/").startswith(folder_lower)
            ]

        # Sort by mtime descending
        all_docs.sort(key=lambda d: d.get("mtime", 0), reverse=True)

        results = []
        for doc in all_docs[skip : skip + limit]:
            results.append(NoteMetadata(
                path=doc.get("path", doc["_id"]),
                size=doc.get("size", 0),
                ctime=doc.get("ctime", 0),
                mtime=doc.get("mtime", 0),
                doc_type=doc.get("type", "plain"),
                chunk_count=len(doc.get("children", [])),
            ))
        return results

    async def read_note(self, path: str) -> NoteContent | None:
        """Read a note's full content by reassembling chunks in order."""
        doc = await self._get_doc(path)
        if not doc:
            return None

        chunk_ids = doc.get("children", [])
        chunks = await self._fetch_chunks(chunk_ids)

        # Reassemble in order
        content_parts = [chunks.get(cid, "") for cid in chunk_ids]
        content = "".join(content_parts)

        is_binary = doc.get("type") == "newnote"

        return NoteContent(
            path=doc.get("path", path),
            content=content,
            size=doc.get("size", 0),
            is_binary=is_binary,
        )

    async def list_folders(self) -> list[FolderInfo]:
        """Extract unique folder paths from all file docs."""
        all_docs = await self._get_all_file_docs()
        folder_counts: dict[str, int] = defaultdict(int)

        for doc in all_docs:
            path = doc.get("path", doc.get("_id", ""))
            parts = path.rsplit("/", 1)
            if len(parts) == 2:
                folder = parts[0]
                folder_counts[folder] += 1
            else:
                folder_counts["(root)"] += 1

        results = [
            FolderInfo(path=f, note_count=c)
            for f, c in sorted(folder_counts.items())
        ]
        return results

    # ── Write operations ───────────────────────────────────────────

    async def write_note(
        self, path: str, content: str, is_binary: bool = False
    ) -> bool:
        """Create or update a note. Returns True on success."""
        client = await self._get_client()
        e2ee = await self._get_e2ee()
        vault_path = path.lstrip("/")

        # Prepare chunks
        if is_binary:
            raw = content.encode("utf-8") if isinstance(content, str) else content
            encoded_content = base64.b64encode(raw).decode("ascii")
            chunks_data = [
                encoded_content[i : i + CHUNK_SIZE]
                for i in range(0, len(encoded_content), CHUNK_SIZE)
            ]
            file_size = len(raw)
            doc_type = "newnote"
        else:
            chunks_data = [content]
            file_size = len(content.encode("utf-8"))
            doc_type = "plain"

        # Create chunk docs
        chunk_ids = []
        for chunk_data in chunks_data:
            if e2ee:
                chunk_id = generate_encrypted_chunk_id(chunk_data)
                encrypted_data = e2ee.encrypt_chunk(chunk_data)
                chunk_doc = {
                    "_id": chunk_id,
                    "data": encrypted_data,
                    "type": "leaf",
                    "e_": True,
                }
            else:
                chunk_id = generate_chunk_id()
                chunk_doc = {
                    "_id": chunk_id,
                    "data": chunk_data,
                    "type": "leaf",
                }
            resp = await client.put(
                f"/{encode_doc_id(chunk_id)}", json=chunk_doc
            )
            # 409 on deterministic encrypted chunk IDs means content already
            # exists (content-addressed) — safe to skip.
            if resp.status_code == 409 and e2ee:
                pass
            else:
                resp.raise_for_status()
            chunk_ids.append(chunk_id)

        now_ms = int(time.time() * 1000)

        # Check existing doc
        existing = await self._get_doc(vault_path)

        if e2ee:
            doc_id = e2ee.generate_obfuscated_doc_id(vault_path)
            encrypted_path = e2ee.encrypt_metadata({
                "path": vault_path,
                "mtime": now_ms,
                "ctime": existing.get("ctime", now_ms) if existing else now_ms,
                "size": file_size,
                "children": chunk_ids,
            })

            if existing:
                existing["path"] = encrypted_path
                existing["children"] = []
                existing["mtime"] = 0
                existing["ctime"] = 0
                existing["size"] = 0
                existing["type"] = doc_type
                existing_id = encode_doc_id(existing["_id"])
                resp = await client.put(f"/{existing_id}", json=existing)
                if resp.status_code == 409:
                    self._doc_cache = None
                    fresh = await self._get_doc(vault_path)
                    if fresh:
                        fresh["path"] = encrypted_path
                        fresh["children"] = []
                        fresh["mtime"] = 0
                        fresh["ctime"] = 0
                        fresh["size"] = 0
                        fresh["type"] = doc_type
                        fresh_id = encode_doc_id(fresh["_id"])
                        resp = await client.put(f"/{fresh_id}", json=fresh)
                resp.raise_for_status()
            else:
                new_doc = {
                    "_id": doc_id,
                    "children": [],
                    "path": encrypted_path,
                    "ctime": 0,
                    "mtime": 0,
                    "size": 0,
                    "type": doc_type,
                    "eden": {},
                }
                encoded_id = encode_doc_id(doc_id)
                resp = await client.put(f"/{encoded_id}", json=new_doc)
                resp.raise_for_status()

            # Invalidate cache for the written path
            if self._doc_cache is not None:
                self._doc_cache.pop(vault_path.lower(), None)
        else:
            doc_id = normalize_doc_id(vault_path)
            encoded_id = encode_doc_id(doc_id)

            if existing:
                existing["children"] = chunk_ids
                existing["mtime"] = now_ms
                existing["size"] = file_size
                existing["type"] = doc_type
                existing_id = encode_doc_id(existing["_id"])
                resp = await client.put(f"/{existing_id}", json=existing)
                if resp.status_code == 409:
                    fresh = await self._get_doc(vault_path)
                    if fresh:
                        fresh["children"] = chunk_ids
                        fresh["mtime"] = now_ms
                        fresh["size"] = file_size
                        fresh["type"] = doc_type
                        fresh_id = encode_doc_id(fresh["_id"])
                        resp = await client.put(f"/{fresh_id}", json=fresh)
                resp.raise_for_status()
            else:
                new_doc = {
                    "_id": doc_id,
                    "children": chunk_ids,
                    "path": vault_path,
                    "ctime": now_ms,
                    "mtime": now_ms,
                    "size": file_size,
                    "type": doc_type,
                    "eden": {},
                }
                resp = await client.put(f"/{encoded_id}", json=new_doc)
                resp.raise_for_status()

        return True

    async def append_note(self, path: str, content: str) -> bool:
        """Append content to an existing note. Returns True on success."""
        client = await self._get_client()
        e2ee = await self._get_e2ee()
        vault_path = path.lstrip("/")

        doc = await self._get_doc(path)
        if not doc:
            raise ValueError(f"Note not found: {path}")

        # Work on a copy to avoid mutating the cache
        doc = dict(doc)

        children = doc.get("children", [])
        if not children:
            raise ValueError(f"Note has no chunks: {path}")

        # Fetch all chunks (already decrypted by _fetch_chunks)
        chunks = await self._fetch_chunks(children)

        # Get last chunk and append
        last_chunk_id = children[-1]
        last_data = chunks.get(last_chunk_id, "")
        new_data = last_data + content

        # Create new chunk with appended content
        if e2ee:
            new_chunk_id = generate_encrypted_chunk_id(new_data)
            encrypted_data = e2ee.encrypt_chunk(new_data)
            chunk_doc = {
                "_id": new_chunk_id,
                "data": encrypted_data,
                "type": "leaf",
                "e_": True,
            }
        else:
            new_chunk_id = generate_chunk_id()
            chunk_doc = {
                "_id": new_chunk_id,
                "data": new_data,
                "type": "leaf",
            }
        resp = await client.put(
            f"/{encode_doc_id(new_chunk_id)}", json=chunk_doc
        )
        # 409 on deterministic encrypted chunk IDs = content-addressed, safe to skip.
        if resp.status_code == 409 and e2ee:
            pass
        else:
            resp.raise_for_status()

        # Compute total size
        total_size = 0
        for cid in children:
            if cid == last_chunk_id:
                total_size += len(new_data.encode("utf-8"))
            else:
                total_size += len(chunks.get(cid, "").encode("utf-8"))

        now_ms = int(time.time() * 1000)

        # Build new children list
        new_children = list(children)
        new_children[-1] = new_chunk_id

        if e2ee:
            # Re-encrypt metadata with updated children and size
            encrypted_path = e2ee.encrypt_metadata({
                "path": vault_path,
                "mtime": now_ms,
                "ctime": doc.get("ctime", now_ms),
                "size": total_size,
                "children": new_children,
            })
            doc["path"] = encrypted_path
            doc["children"] = []
            doc["mtime"] = 0
            doc["ctime"] = 0
            doc["size"] = 0
        else:
            doc["children"] = new_children
            doc["mtime"] = now_ms
            doc["size"] = total_size

        doc_encoded = encode_doc_id(doc["_id"])
        resp = await client.put(f"/{doc_encoded}", json=doc)
        if resp.status_code == 409:
            self._doc_cache = None
            fresh = await self._get_doc(path)
            if fresh:
                fresh = dict(fresh)
                if e2ee:
                    fresh["path"] = encrypted_path
                    fresh["children"] = []
                    fresh["mtime"] = 0
                    fresh["ctime"] = 0
                    fresh["size"] = 0
                else:
                    fresh["children"] = new_children
                    fresh["mtime"] = int(time.time() * 1000)
                    fresh["size"] = total_size
                fresh_id = encode_doc_id(fresh["_id"])
                resp = await client.put(f"/{fresh_id}", json=fresh)
        resp.raise_for_status()

        # Invalidate cache
        if self._doc_cache is not None:
            self._doc_cache.pop(vault_path.lower(), None)

        return True

    async def delete_note(self, path: str) -> bool:
        """Delete a note and all its chunks. Returns True on success."""
        client = await self._get_client()
        vault_path = path.lstrip("/")

        doc = await self._get_doc(path)
        if not doc:
            raise ValueError(f"Note not found: {path}")

        # Delete chunks first
        chunk_ids = doc.get("children", [])
        for chunk_id in chunk_ids:
            # Get chunk rev
            resp = await client.get(f"/{encode_doc_id(chunk_id)}")
            if resp.status_code == 200:
                chunk_rev = resp.json().get("_rev")
                await client.delete(
                    f"/{encode_doc_id(chunk_id)}",
                    params={"rev": chunk_rev},
                )

        # Delete the doc
        doc_rev = doc.get("_rev")
        doc_encoded = encode_doc_id(doc["_id"])
        resp = await client.delete(f"/{doc_encoded}", params={"rev": doc_rev})
        if resp.status_code == 409:
            fresh = await self._get_doc(path)
            if fresh:
                fresh_id = encode_doc_id(fresh["_id"])
                resp = await client.delete(
                    f"/{fresh_id}", params={"rev": fresh["_rev"]}
                )
        resp.raise_for_status()

        # Invalidate cache
        if self._doc_cache is not None:
            self._doc_cache.pop(vault_path.lower(), None)

        return True

    # ── Search ─────────────────────────────────────────────────────

    async def search_notes(
        self, query: str, folder: str | None = None, limit: int = 20
    ) -> list[SearchResult]:
        """Search note content.

        For encrypted vaults, Mango regex cannot match encrypted data, so
        we fetch and decrypt chunks in-memory.  For non-encrypted vaults,
        the original Mango-based approach is used.
        """
        e2ee = await self._get_e2ee()

        if e2ee:
            return await self._search_notes_encrypted(query, folder, limit)

        return await self._search_notes_plain(query, folder, limit)

    async def _search_notes_encrypted(
        self, query: str, folder: str | None = None, limit: int = 20
    ) -> list[SearchResult]:
        """In-memory search over decrypted content for encrypted vaults."""
        import re

        all_docs = await self._get_all_file_docs()

        if folder:
            folder_lower = folder.strip("/").lower() + "/"
            all_docs = [
                d for d in all_docs
                if d.get("path", "").lower().startswith(folder_lower)
            ]

        pattern = re.compile(re.escape(query), re.IGNORECASE)
        note_matches: dict[str, list[str]] = defaultdict(list)

        # Scan up to limit * 10 notes to bound work
        scan_limit = limit * 10
        for doc in all_docs[:scan_limit]:
            if doc.get("type") == "newnote":
                continue
            chunk_ids = doc.get("children", [])
            if not chunk_ids:
                continue

            chunks = await self._fetch_chunks(chunk_ids)
            content = "".join(chunks.get(cid, "") for cid in chunk_ids)
            doc_path = doc.get("path", doc.get("_id", ""))

            for match in pattern.finditer(content):
                start = max(0, match.start() - 60)
                end = min(len(content), match.end() + 60)
                snippet = content[start:end].replace("\n", " ").strip()
                if start > 0:
                    snippet = "..." + snippet
                if end < len(content):
                    snippet = snippet + "..."
                note_matches[doc_path].append(snippet)

            if len(note_matches) >= limit:
                break

        results = []
        for path, snippets in note_matches.items():
            results.append(SearchResult(
                path=path,
                matches=len(snippets),
                snippets=snippets[:3],
            ))
        results.sort(key=lambda r: r.matches, reverse=True)
        return results[:limit]

    async def _search_notes_plain(
        self, query: str, folder: str | None = None, limit: int = 20
    ) -> list[SearchResult]:
        """Mango-based search for non-encrypted vaults."""
        import re

        client = await self._get_client()

        # Build chunk-to-parent reverse map
        all_docs = await self._get_all_file_docs()
        chunk_to_parent: dict[str, dict] = {}
        for doc in all_docs:
            for cid in doc.get("children", []):
                chunk_to_parent[cid] = doc

        query_escaped = re.escape(query)
        mango = {
            "selector": {
                "type": "leaf",
                "data": {"$regex": f"(?i){query_escaped}"},
            },
            "fields": ["_id", "data"],
            "limit": 5000,
        }
        resp = await client.post("/_find", json=mango)
        resp.raise_for_status()
        matching_chunks = resp.json().get("docs", [])

        note_matches: dict[str, list[str]] = defaultdict(list)
        for chunk in matching_chunks:
            chunk_id = chunk["_id"]
            parent = chunk_to_parent.get(chunk_id)
            if not parent:
                continue
            parent_path = parent.get("path", parent.get("_id", ""))

            if folder:
                folder_lower = folder.strip("/").lower() + "/"
                if not parent_path.lower().startswith(folder_lower):
                    continue

            data = chunk.get("data", "")
            pattern = re.compile(re.escape(query), re.IGNORECASE)
            match = pattern.search(data)
            if match:
                start = max(0, match.start() - 60)
                end = min(len(data), match.end() + 60)
                snippet = data[start:end].replace("\n", " ").strip()
                if start > 0:
                    snippet = "..." + snippet
                if end < len(data):
                    snippet = snippet + "..."
                note_matches[parent_path].append(snippet)

        results = []
        for path, snippets in note_matches.items():
            results.append(SearchResult(
                path=path,
                matches=len(snippets),
                snippets=snippets[:3],
            ))
        results.sort(key=lambda r: r.matches, reverse=True)
        return results[:limit]

    # ── Frontmatter operations ─────────────────────────────────────

    async def read_frontmatter(self, path: str) -> dict | None:
        """Read and parse frontmatter from a note. Returns None if no frontmatter."""
        note = await self.read_note(path)
        if not note or note.is_binary:
            return None
        fm, _ = extract_frontmatter(note.content)
        return fm

    async def update_frontmatter(self, path: str, properties: dict) -> bool:
        """Merge properties into a note's frontmatter. Creates frontmatter if absent."""
        note = await self.read_note(path)
        if not note:
            raise ValueError(f"Note not found: {path}")
        if note.is_binary:
            raise ValueError(f"Cannot set frontmatter on binary file: {path}")
        new_content = set_frontmatter(note.content, properties)
        return await self.write_note(path, new_content)

    # ── Tag operations ─────────────────────────────────────────────

    async def _read_note_content(self, doc: dict) -> str | None:
        """Read content from a file doc (fetch + reassemble chunks)."""
        chunk_ids = doc.get("children", [])
        if not chunk_ids:
            return None
        chunks = await self._fetch_chunks(chunk_ids)
        return "".join(chunks.get(cid, "") for cid in chunk_ids)

    async def list_tags(self, folder: str | None = None) -> dict[str, int]:
        """Scan all notes and return tag -> count mapping."""
        all_docs = await self._get_all_file_docs()
        if folder:
            folder_lower = folder.strip("/").lower() + "/"
            all_docs = [
                d for d in all_docs
                if d.get("path", d.get("_id", "")).lower().lstrip("/").startswith(folder_lower)
            ]

        tag_counts: dict[str, int] = defaultdict(int)
        for doc in all_docs:
            if doc.get("type") == "newnote":
                continue
            content = await self._read_note_content(doc)
            if not content:
                continue
            for tag in extract_tags(content):
                tag_counts[tag] += 1

        return dict(sorted(tag_counts.items(), key=lambda x: x[1], reverse=True))

    async def search_by_tag(
        self, tag: str, folder: str | None = None, limit: int = 20
    ) -> list[NoteMetadata]:
        """Find notes containing a specific tag (frontmatter or inline)."""
        all_docs = await self._get_all_file_docs()
        if folder:
            folder_lower = folder.strip("/").lower() + "/"
            all_docs = [
                d for d in all_docs
                if d.get("path", d.get("_id", "")).lower().lstrip("/").startswith(folder_lower)
            ]

        results = []
        tag_lower = tag.lower().lstrip("#")
        for doc in all_docs:
            if doc.get("type") == "newnote":
                continue
            content = await self._read_note_content(doc)
            if not content:
                continue
            note_tags = [t.lower() for t in extract_tags(content)]
            if tag_lower in note_tags:
                results.append(NoteMetadata(
                    path=doc.get("path", doc["_id"]),
                    size=doc.get("size", 0),
                    ctime=doc.get("ctime", 0),
                    mtime=doc.get("mtime", 0),
                    doc_type=doc.get("type", "plain"),
                    chunk_count=len(doc.get("children", [])),
                ))
                if len(results) >= limit:
                    break
        return results

    # ── Link / backlink operations ─────────────────────────────────

    async def get_outbound_links(self, path: str) -> list[str]:
        """Extract wikilink targets from a single note."""
        note = await self.read_note(path)
        if not note or note.is_binary:
            return []
        return extract_wikilinks(note.content)

    async def get_backlinks(self, path: str) -> list[BacklinkInfo]:
        """Find all notes that contain a wikilink pointing to the given path."""
        import re

        # Normalize target: strip folder prefix and extension for matching
        target_name = path.rsplit("/", 1)[-1]  # filename
        if target_name.endswith(".md"):
            target_name = target_name[:-3]
        target_lower = target_name.lower()

        all_docs = await self._get_all_file_docs()
        results = []

        for doc in all_docs:
            doc_path = doc.get("path", doc.get("_id", ""))
            if doc.get("type") == "newnote":
                continue
            content = await self._read_note_content(doc)
            if not content:
                continue

            links = extract_wikilinks(content)
            link_names_lower = [l.rsplit("/", 1)[-1].lower() for l in links]

            if target_lower in link_names_lower:
                # Extract context snippet around the link
                pattern = re.compile(
                    r"(?:^|\n)([^\n]*\[\[" + re.escape(target_name) + r"[^\]]*\]\][^\n]*)",
                    re.IGNORECASE,
                )
                m = pattern.search(content)
                ctx = m.group(1).strip() if m else ""
                results.append(BacklinkInfo(source_path=doc_path, context=ctx))

        return results
