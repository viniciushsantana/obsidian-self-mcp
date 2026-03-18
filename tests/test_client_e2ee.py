"""Integration tests for client with E2EE enabled."""

import base64
import json

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from obsidian_self_mcp.config import Config
from obsidian_self_mcp.client import ObsidianVaultClient
from obsidian_self_mcp.encryption import (
    E2EEHandler,
    ENCRYPTED_META_PREFIX,
    HKDF_ENCRYPTED_PREFIX,
    detect_encryption_version,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def pbkdf2_salt():
    return b"\x01" * 32


@pytest.fixture
def handler(pbkdf2_salt):
    return E2EEHandler(passphrase="test-pass", pbkdf2_salt=pbkdf2_salt)


@pytest.fixture
def encrypted_config():
    return Config(
        couch_url="http://localhost:5984",
        couch_user="user",
        couch_pass="pass",
        db_name="test-db",
        passphrase="test-pass",
    )


@pytest.fixture
def plain_config():
    return Config(
        couch_url="http://localhost:5984",
        couch_user="user",
        couch_pass="pass",
        db_name="test-db",
        passphrase=None,
    )


def _make_mock_response(status_code=200, json_data=None):
    """Create a mock httpx response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data or {}
    resp.raise_for_status = MagicMock()
    return resp


def _salt_response(salt_bytes):
    """Mock response for the PBKDF2 salt fetch."""
    salt_b64 = base64.b64encode(salt_bytes).decode("ascii")
    return _make_mock_response(200, {
        "_id": "_local/obsidian_livesync_sync_parameters",
        "pbkdf2salt": salt_b64,
    })


# ---------------------------------------------------------------------------
# Task 11: Read path E2EE integration
# ---------------------------------------------------------------------------

class TestReadPathE2EE:
    """Test read_note decrypts chunks and metadata for encrypted vaults."""

    @pytest.mark.asyncio
    async def test_read_note_decrypts_chunks(self, handler, encrypted_config, pbkdf2_salt):
        """read_note should transparently decrypt HKDF-encrypted chunk data."""
        vault_path = "notes/test.md"
        plaintext = "Hello, encrypted world!"

        # Prepare encrypted chunk
        encrypted_data = handler.encrypt_chunk(plaintext)
        chunk_id = "h:+abc123def456"

        # Prepare f: doc with encrypted metadata
        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 1000,
            "ctime": 900,
            "size": len(plaintext),
            "children": [chunk_id],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-abc",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        # Chunk doc
        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-chunk",
            "data": encrypted_data,
            "type": "leaf",
            "e_": True,
        }

        # Mock httpx client
        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            params = kwargs.get("params", {})
            # PBKDF2 salt fetch
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            # _all_docs range queries for _get_all_file_docs
            if "/_all_docs" in url:
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                # Chunk fetch
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        result = await client.read_note(vault_path)

        assert result is not None
        assert result.content == plaintext
        assert result.path == vault_path

    @pytest.mark.asyncio
    async def test_read_note_no_encryption(self, plain_config):
        """read_note should work unchanged for non-encrypted vaults."""
        vault_path = "notes/test.md"
        plaintext = "Hello, plaintext world!"
        doc_id = "notes/test.md"
        chunk_id = "h:abc123def456"

        doc = {
            "_id": doc_id,
            "_rev": "1-abc",
            "path": vault_path,
            "mtime": 1000,
            "ctime": 900,
            "size": len(plaintext),
            "children": [chunk_id],
            "type": "plain",
            "eden": {},
        }
        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-chunk",
            "data": plaintext,
            "type": "leaf",
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "/_local/" in url:
                return _make_mock_response(404)
            encoded = url.lstrip("/")
            if encoded:
                return _make_mock_response(200, doc)
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=plain_config)
        client._client = mock_client

        result = await client.read_note(vault_path)

        assert result is not None
        assert result.content == plaintext

    @pytest.mark.asyncio
    async def test_fetch_chunks_decrypts_hkdf(self, handler, encrypted_config, pbkdf2_salt):
        """_fetch_chunks should decrypt HKDF chunks when E2EE is active."""
        plaintext = "decrypted chunk data"
        encrypted = handler.encrypt_chunk(plaintext)
        chunk_id = "h:+somehashvalue"

        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-x",
            "data": encrypted,
            "type": "leaf",
            "e_": True,
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        result = await client._fetch_chunks([chunk_id])
        assert result[chunk_id] == plaintext

    @pytest.mark.asyncio
    async def test_get_all_file_docs_decrypts_metadata(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """_get_all_file_docs should decrypt obfuscated f: doc metadata."""
        vault_path = "notes/encrypted.md"
        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 5000,
            "ctime": 4000,
            "size": 42,
            "children": ["h:+chunk1"],
        }
        encrypted_path = handler.encrypt_metadata(meta)

        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-r",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        docs = await client._get_all_file_docs()

        assert len(docs) == 1
        assert docs[0]["path"] == vault_path
        assert docs[0]["mtime"] == 5000
        assert docs[0]["ctime"] == 4000
        assert docs[0]["size"] == 42
        assert docs[0]["children"] == ["h:+chunk1"]

    @pytest.mark.asyncio
    async def test_get_all_file_docs_skips_syncinfo(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """_get_all_file_docs should skip the syncinfo document."""
        syncinfo_doc = {
            "_id": "syncinfo",
            "_rev": "1-s",
            "type": "plain",
            "children": [],
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": syncinfo_doc, "id": "syncinfo"}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        docs = await client._get_all_file_docs()
        assert len(docs) == 0

    @pytest.mark.asyncio
    async def test_get_doc_uses_cache_for_encrypted(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """_get_doc with E2EE should use path-based cache from _get_all_file_docs."""
        vault_path = "notes/cached.md"
        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 100,
            "ctime": 50,
            "size": 10,
            "children": ["h:+c1"],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        mock_client = AsyncMock()
        call_count = {"all_docs": 0}

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                call_count["all_docs"] += 1
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        # First call populates cache
        doc1 = await client._get_doc(vault_path)
        assert doc1 is not None
        assert doc1["path"] == vault_path

        # Second call uses cache (no additional _all_docs calls)
        all_docs_before = call_count["all_docs"]
        doc2 = await client._get_doc(vault_path)
        assert doc2 is not None
        assert call_count["all_docs"] == all_docs_before

    @pytest.mark.asyncio
    async def test_list_notes_decrypted(self, handler, encrypted_config, pbkdf2_salt):
        """list_notes should return decrypted metadata for encrypted vaults."""
        vault_path = "notes/listed.md"
        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 2000,
            "ctime": 1500,
            "size": 99,
            "children": ["h:+c1", "h:+c2"],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        results = await client.list_notes()
        assert len(results) == 1
        assert results[0].path == vault_path
        assert results[0].mtime == 2000
        assert results[0].size == 99
        assert results[0].chunk_count == 2


# ---------------------------------------------------------------------------
# Task 12: Write path E2EE integration
# ---------------------------------------------------------------------------

class TestWritePathE2EE:
    """Test write_note produces encrypted chunks and metadata."""

    @pytest.mark.asyncio
    async def test_write_note_encrypted_new(self, handler, encrypted_config, pbkdf2_salt):
        """write_note should produce encrypted chunks with h:+ IDs and f: parent doc."""
        vault_path = "notes/new-encrypted.md"
        content = "Hello, encrypted write!"

        written_docs = {}

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                # No existing docs
                return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            json_data = kwargs.get("json", {})
            doc_id = json_data.get("_id", "")
            written_docs[doc_id] = json_data
            return _make_mock_response(201, {"ok": True, "id": doc_id, "rev": "1-new"})

        async def mock_post(url, **kwargs):
            return _make_mock_response(200, {"rows": []})

        mock_client.get = mock_get
        mock_client.put = mock_put
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        result = await client.write_note(vault_path, content)
        assert result is True

        # Verify chunk doc has h:+ prefix, e_: True, and encrypted data
        chunk_docs = {k: v for k, v in written_docs.items() if k.startswith("h:+")}
        assert len(chunk_docs) == 1
        chunk_doc = list(chunk_docs.values())[0]
        assert chunk_doc["e_"] is True
        assert chunk_doc["data"].startswith(HKDF_ENCRYPTED_PREFIX)
        assert chunk_doc["type"] == "leaf"

        # Verify the data can be decrypted back
        decrypted = handler.decrypt_chunk(chunk_doc["data"])
        assert decrypted == content

        # Verify parent doc has f: ID and encrypted metadata path
        f_docs = {k: v for k, v in written_docs.items() if k.startswith("f:")}
        assert len(f_docs) == 1
        f_doc = list(f_docs.values())[0]
        assert f_doc["path"].startswith(ENCRYPTED_META_PREFIX)
        assert f_doc["mtime"] == 0  # zeroed out
        assert f_doc["ctime"] == 0
        assert f_doc["size"] == 0
        assert f_doc["children"] == []  # metadata children are inside encrypted path

        # Verify metadata decrypts correctly
        meta = handler.decrypt_metadata(f_doc["path"])
        assert meta["path"] == vault_path
        assert meta["size"] == len(content.encode("utf-8"))
        assert len(meta["children"]) == 1
        assert meta["children"][0].startswith("h:+")

    @pytest.mark.asyncio
    async def test_write_note_encrypted_update(self, handler, encrypted_config, pbkdf2_salt):
        """write_note should update an existing encrypted doc."""
        vault_path = "notes/existing-encrypted.md"
        new_content = "Updated encrypted content"

        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        old_meta = {
            "path": vault_path,
            "mtime": 1000,
            "ctime": 500,
            "size": 10,
            "children": ["h:+old"],
        }
        encrypted_path = handler.encrypt_metadata(old_meta)
        existing_f_doc = {
            "_id": f_doc_id,
            "_rev": "1-old",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        written_docs = {}
        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": existing_f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            json_data = kwargs.get("json", {})
            doc_id = json_data.get("_id", "")
            written_docs[doc_id] = json_data
            return _make_mock_response(201, {"ok": True, "id": doc_id, "rev": "2-new"})

        async def mock_post(url, **kwargs):
            return _make_mock_response(200, {"rows": []})

        mock_client.get = mock_get
        mock_client.put = mock_put
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        result = await client.write_note(vault_path, new_content)
        assert result is True

        # Updated parent doc should preserve ctime from original metadata
        f_doc = written_docs.get(f_doc_id)
        assert f_doc is not None
        meta = handler.decrypt_metadata(f_doc["path"])
        assert meta["ctime"] == 500  # preserved from existing
        assert meta["path"] == vault_path

    @pytest.mark.asyncio
    async def test_write_note_plain_unchanged(self, plain_config):
        """write_note should work unchanged for non-encrypted vaults."""
        vault_path = "notes/plain.md"
        content = "Plain write content"

        written_docs = {}
        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            # No encrypted setup needed
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            json_data = kwargs.get("json", {})
            doc_id = json_data.get("_id", "")
            written_docs[doc_id] = json_data
            return _make_mock_response(201, {"ok": True, "id": doc_id, "rev": "1-new"})

        mock_client.get = mock_get
        mock_client.put = mock_put
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=plain_config)
        client._client = mock_client

        result = await client.write_note(vault_path, content)
        assert result is True

        # Chunk should be plaintext with h: prefix (no +)
        chunk_docs = {k: v for k, v in written_docs.items() if k.startswith("h:")}
        assert len(chunk_docs) == 1
        chunk_doc = list(chunk_docs.values())[0]
        assert chunk_doc["data"] == content
        assert "e_" not in chunk_doc

        # Parent doc should have plaintext path and metadata
        parent_docs = {k: v for k, v in written_docs.items() if not k.startswith("h:")}
        assert len(parent_docs) == 1
        parent = list(parent_docs.values())[0]
        assert parent["path"] == vault_path
        assert parent["size"] == len(content.encode("utf-8"))
        assert parent["children"][0].startswith("h:")

    @pytest.mark.asyncio
    async def test_write_note_invalidates_cache(self, handler, encrypted_config, pbkdf2_salt):
        """write_note should invalidate the doc cache entry for the written path."""
        vault_path = "notes/cached-write.md"
        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 1000,
            "ctime": 500,
            "size": 10,
            "children": ["h:+old"],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            return _make_mock_response(201, {"ok": True})

        async def mock_post(url, **kwargs):
            return _make_mock_response(200, {"rows": []})

        mock_client.get = mock_get
        mock_client.put = mock_put
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        # Populate cache first
        await client._get_doc(vault_path)
        assert client._doc_cache is not None
        assert vault_path.lower() in client._doc_cache

        # Write should invalidate
        await client.write_note(vault_path, "new content")
        assert vault_path.lower() not in client._doc_cache


# ---------------------------------------------------------------------------
# Task 13: Search E2EE integration
# ---------------------------------------------------------------------------

class TestSearchE2EE:
    """Test search_notes with in-memory decryption for encrypted vaults."""

    @pytest.mark.asyncio
    async def test_search_finds_content_in_encrypted_chunks(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """search_notes should find content inside decrypted chunks."""
        vault_path = "notes/searchable.md"
        content = "The quick brown fox jumps over the lazy dog"

        # Encrypt the content
        encrypted_data = handler.encrypt_chunk(content)
        chunk_id = "h:+searchchunk"

        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 3000,
            "ctime": 2000,
            "size": len(content),
            "children": [chunk_id],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-c",
            "data": encrypted_data,
            "type": "leaf",
            "e_": True,
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        results = await client.search_notes("brown fox")
        assert len(results) == 1
        assert results[0].path == vault_path
        assert results[0].matches >= 1
        assert any("brown fox" in s for s in results[0].snippets)

    @pytest.mark.asyncio
    async def test_search_no_match_in_encrypted(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """search_notes should return empty when query doesn't match."""
        vault_path = "notes/nope.md"
        content = "Nothing interesting here"

        encrypted_data = handler.encrypt_chunk(content)
        chunk_id = "h:+nomatch"

        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 1000,
            "ctime": 500,
            "size": len(content),
            "children": [chunk_id],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-c",
            "data": encrypted_data,
            "type": "leaf",
            "e_": True,
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        results = await client.search_notes("nonexistent term")
        assert len(results) == 0

    @pytest.mark.asyncio
    async def test_search_encrypted_with_folder_filter(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """search_notes should respect folder filter for encrypted vaults."""
        path1 = "notes/found.md"
        path2 = "archive/old.md"
        content = "shared keyword here"

        enc_data = handler.encrypt_chunk(content)
        chunk_id1 = "h:+c1"
        chunk_id2 = "h:+c2"

        f_id1 = handler.generate_obfuscated_doc_id(path1)
        f_id2 = handler.generate_obfuscated_doc_id(path2)

        def make_f_doc(f_id, vpath, cid):
            meta = {
                "path": vpath,
                "mtime": 1000,
                "ctime": 500,
                "size": len(content),
                "children": [cid],
            }
            return {
                "_id": f_id,
                "_rev": "1-x",
                "path": handler.encrypt_metadata(meta),
                "mtime": 0, "ctime": 0, "size": 0, "children": [],
                "type": "plain", "eden": {},
            }

        f_doc1 = make_f_doc(f_id1, path1, chunk_id1)
        f_doc2 = make_f_doc(f_id2, path2, chunk_id2)

        chunk_doc1 = {"_id": chunk_id1, "_rev": "1-c", "data": enc_data, "type": "leaf", "e_": True}
        chunk_doc2 = {"_id": chunk_id2, "_rev": "1-c", "data": handler.encrypt_chunk(content), "type": "leaf", "e_": True}

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [
                            {"doc": f_doc1, "id": f_id1},
                            {"doc": f_doc2, "id": f_id2},
                        ],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                req_keys = kwargs.get("json", {}).get("keys", [])
                rows = []
                for cid in req_keys:
                    if cid == chunk_id1:
                        rows.append({"id": cid, "doc": chunk_doc1})
                    elif cid == chunk_id2:
                        rows.append({"id": cid, "doc": chunk_doc2})
                return _make_mock_response(200, {"rows": rows})
            return _make_mock_response(404)

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        results = await client.search_notes("keyword", folder="notes")
        assert len(results) == 1
        assert results[0].path == path1


# ---------------------------------------------------------------------------
# Task 14: append_note and delete_note E2EE support
# ---------------------------------------------------------------------------

class TestAppendDeleteE2EE:
    """Test append_note and delete_note with E2EE enabled."""

    @pytest.mark.asyncio
    async def test_append_note_encrypted(self, handler, encrypted_config, pbkdf2_salt):
        """append_note should re-encrypt the last chunk and metadata."""
        vault_path = "notes/appendable.md"
        original_content = "Original content"
        append_content = " plus appended"

        # Encrypted original chunk
        encrypted_data = handler.encrypt_chunk(original_content)
        chunk_id = "h:+origchunk"

        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 2000,
            "ctime": 1000,
            "size": len(original_content),
            "children": [chunk_id],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-c",
            "data": encrypted_data,
            "type": "leaf",
            "e_": True,
        }

        written_docs = {}
        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            json_data = kwargs.get("json", {})
            doc_id = json_data.get("_id", "")
            written_docs[doc_id] = json_data
            return _make_mock_response(201, {"ok": True, "id": doc_id, "rev": "2-new"})

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.put = mock_put
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        result = await client.append_note(vault_path, append_content)
        assert result is True

        # New chunk should be encrypted with h:+ prefix
        new_chunk_docs = {
            k: v for k, v in written_docs.items()
            if k.startswith("h:+") and k != chunk_id
        }
        assert len(new_chunk_docs) == 1
        new_chunk = list(new_chunk_docs.values())[0]
        assert new_chunk["e_"] is True
        decrypted = handler.decrypt_chunk(new_chunk["data"])
        assert decrypted == original_content + append_content

        # Parent doc should have re-encrypted metadata
        updated_parent = written_docs.get(f_doc_id)
        assert updated_parent is not None
        assert updated_parent["path"].startswith(ENCRYPTED_META_PREFIX)
        new_meta = handler.decrypt_metadata(updated_parent["path"])
        assert new_meta["path"] == vault_path
        assert new_meta["ctime"] == 1000  # preserved
        assert len(new_meta["children"]) == 1
        assert new_meta["children"][0] != chunk_id  # new chunk ID

    @pytest.mark.asyncio
    async def test_append_note_plain_unchanged(self, plain_config):
        """append_note without E2EE should still work as before."""
        vault_path = "notes/plain-append.md"
        doc_id = "notes/plain-append.md"
        chunk_id = "h:abc123"
        original_data = "Original"
        append_data = " appended"

        doc = {
            "_id": doc_id,
            "_rev": "1-abc",
            "path": vault_path,
            "mtime": 1000,
            "ctime": 500,
            "size": len(original_data),
            "children": [chunk_id],
            "type": "plain",
            "eden": {},
        }
        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-chunk",
            "data": original_data,
            "type": "leaf",
        }

        written_docs = {}
        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/" in url:
                return _make_mock_response(404)
            encoded = url.lstrip("/")
            if encoded:
                return _make_mock_response(200, doc)
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            json_data = kwargs.get("json", {})
            doc_id_put = json_data.get("_id", "")
            written_docs[doc_id_put] = json_data
            return _make_mock_response(201, {"ok": True})

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.put = mock_put
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=plain_config)
        client._client = mock_client

        result = await client.append_note(vault_path, append_data)
        assert result is True

        # Chunk should be plaintext
        new_chunks = {k: v for k, v in written_docs.items() if k.startswith("h:")}
        assert len(new_chunks) == 1
        new_chunk = list(new_chunks.values())[0]
        assert new_chunk["data"] == original_data + append_data
        assert "e_" not in new_chunk

    @pytest.mark.asyncio
    async def test_delete_note_encrypted_invalidates_cache(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """delete_note should invalidate doc cache after deletion."""
        vault_path = "notes/deleteme.md"
        chunk_id = "h:+delchunk"

        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 1000,
            "ctime": 500,
            "size": 10,
            "children": [chunk_id],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-c",
            "data": handler.encrypt_chunk("some data"),
            "type": "leaf",
            "e_": True,
        }

        mock_client = AsyncMock()
        deleted_ids = []

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            # Chunk rev lookup
            if chunk_id.replace("+", "%2B") in url or "h%3A%2B" in url:
                return _make_mock_response(200, chunk_doc)
            return _make_mock_response(404)

        async def mock_delete(url, **kwargs):
            deleted_ids.append(url)
            return _make_mock_response(200, {"ok": True})

        mock_client.get = mock_get
        mock_client.delete = mock_delete
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        # Populate cache
        doc = await client._get_doc(vault_path)
        assert doc is not None
        assert client._doc_cache is not None
        assert vault_path.lower() in client._doc_cache

        # Delete
        result = await client.delete_note(vault_path)
        assert result is True

        # Cache should be invalidated for this path
        assert vault_path.lower() not in client._doc_cache

    @pytest.mark.asyncio
    async def test_append_note_does_not_mutate_cache(
        self, handler, encrypted_config, pbkdf2_salt
    ):
        """append_note should work on a copy of the cached doc, not mutate it."""
        vault_path = "notes/cache-safe.md"
        original_content = "Original"

        encrypted_data = handler.encrypt_chunk(original_content)
        chunk_id = "h:+origchunk2"

        f_doc_id = handler.generate_obfuscated_doc_id(vault_path)
        meta = {
            "path": vault_path,
            "mtime": 2000,
            "ctime": 1000,
            "size": len(original_content),
            "children": [chunk_id],
        }
        encrypted_path = handler.encrypt_metadata(meta)
        f_doc = {
            "_id": f_doc_id,
            "_rev": "1-x",
            "path": encrypted_path,
            "mtime": 0,
            "ctime": 0,
            "size": 0,
            "children": [],
            "type": "plain",
            "eden": {},
        }

        chunk_doc = {
            "_id": chunk_id,
            "_rev": "1-c",
            "data": encrypted_data,
            "type": "leaf",
            "e_": True,
        }

        mock_client = AsyncMock()

        async def mock_get(url, **kwargs):
            if "_local/obsidian_livesync_sync_parameters" in url:
                return _salt_response(pbkdf2_salt)
            if "/_all_docs" in url:
                params = kwargs.get("params", {})
                if "endkey" in params:
                    return _make_mock_response(200, {
                        "rows": [{"doc": f_doc, "id": f_doc_id}],
                    })
                else:
                    return _make_mock_response(200, {"rows": []})
            return _make_mock_response(404)

        async def mock_post(url, **kwargs):
            if "/_all_docs" in url:
                return _make_mock_response(200, {
                    "rows": [{"id": chunk_id, "doc": chunk_doc}],
                })
            return _make_mock_response(404)

        async def mock_put(url, **kwargs):
            return _make_mock_response(201, {"ok": True})

        mock_client.get = mock_get
        mock_client.post = mock_post
        mock_client.put = mock_put
        mock_client.is_closed = False

        client = ObsidianVaultClient(config=encrypted_config)
        client._client = mock_client

        # Populate cache via _get_doc
        cached_doc = await client._get_doc(vault_path)
        assert cached_doc is not None
        # After _get_all_file_docs, f_doc has decrypted path (in-place mutation by design)
        assert cached_doc["path"] == vault_path
        # Take a snapshot of the _rev before append
        original_rev = cached_doc.get("_rev")

        # Append should work on a copy — the cached doc's _rev should not
        # be modified (append_note makes a dict copy)
        await client.append_note(vault_path, " appended")

        # The cached doc dict should still have its original _rev
        # (the copy sent to PUT will have been modified, not the cached one)
        assert cached_doc.get("_rev") == original_rev
