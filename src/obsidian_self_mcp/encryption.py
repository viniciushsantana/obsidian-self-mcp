"""E2EE encryption support for Obsidian Self MCP.

Implements the same encryption scheme as obsidian-livesync:
- V2 / HKDF-based chunk encryption (AES-256-GCM with per-chunk derived keys)
- Metadata encryption
- Eden dict encryption
- Strict-mode document validation
- Obfuscated file document ID generation (f: prefix)
"""

from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

IV_LENGTH = 12
HKDF_SALT_LENGTH = 32
PBKDF2_SALT_LENGTH = 32
PBKDF2_ITERATIONS = 310_000

HKDF_ENCRYPTED_PREFIX = "%="
ENCRYPTED_META_PREFIX = "/\\:"
EDEN_ENCRYPTED_KEY_HKDF = "h:++encrypted-hkdf"
EDEN_ENCRYPTED_KEY_V1 = "h:++encrypted"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class EncryptionError(Exception):
    """Raised when encryption or decryption fails."""


# ---------------------------------------------------------------------------
# E2EEHandler
# ---------------------------------------------------------------------------


class E2EEHandler:
    """Handles V2 HKDF-based E2EE encryption/decryption compatible with
    obsidian-livesync's implementation.
    """

    def __init__(self, passphrase: str, pbkdf2_salt: bytes) -> None:
        self._passphrase = passphrase
        self._pbkdf2_salt = pbkdf2_salt
        self._master_key: bytes | None = None

    # ------------------------------------------------------------------
    # Key derivation
    # ------------------------------------------------------------------

    def _get_master_key(self) -> bytes:
        """Derive (and cache) the master key using PBKDF2-HMAC-SHA256."""
        if self._master_key is None:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=self._pbkdf2_salt,
                iterations=PBKDF2_ITERATIONS,
            )
            self._master_key = kdf.derive(self._passphrase.encode("utf-8"))
        return self._master_key

    def _derive_chunk_key(self, hkdf_salt: bytes) -> bytes:
        """Derive a per-chunk AES key via HKDF-SHA256."""
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=hkdf_salt,
            info=b"",
        )
        return hkdf.derive(self._get_master_key())

    # ------------------------------------------------------------------
    # Chunk encryption (V2 / HKDF)
    # ------------------------------------------------------------------

    def encrypt_chunk(self, plaintext: str) -> str:
        """Encrypt *plaintext* and return a ``%=``-prefixed base64 string.

        Binary layout: ``IV (12 bytes) | HKDF salt (32 bytes) | ciphertext+tag``
        """
        iv = os.urandom(IV_LENGTH)
        hkdf_salt = os.urandom(HKDF_SALT_LENGTH)
        key = self._derive_chunk_key(hkdf_salt)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(iv, plaintext.encode("utf-8"), None)
        payload = base64.b64encode(iv + hkdf_salt + ciphertext).decode("ascii")
        return HKDF_ENCRYPTED_PREFIX + payload

    def decrypt_chunk(self, data: str) -> str:
        """Decrypt a ``%=``-prefixed encrypted chunk and return the plaintext."""
        if not data.startswith(HKDF_ENCRYPTED_PREFIX):
            raise EncryptionError(
                f"Expected prefix '{HKDF_ENCRYPTED_PREFIX}', got: {data[:4]!r}"
            )
        try:
            raw = base64.b64decode(data[len(HKDF_ENCRYPTED_PREFIX):])
        except Exception as exc:
            raise EncryptionError(f"Invalid base64 payload: {exc}") from exc

        min_len = IV_LENGTH + HKDF_SALT_LENGTH + 1  # at least 1 byte of ciphertext
        if len(raw) < min_len:
            raise EncryptionError(
                f"Payload too short: {len(raw)} bytes (minimum {min_len})"
            )

        iv = raw[:IV_LENGTH]
        hkdf_salt = raw[IV_LENGTH : IV_LENGTH + HKDF_SALT_LENGTH]
        ciphertext = raw[IV_LENGTH + HKDF_SALT_LENGTH :]
        key = self._derive_chunk_key(hkdf_salt)
        aesgcm = AESGCM(key)
        try:
            plaintext_bytes = aesgcm.decrypt(iv, ciphertext, None)
        except Exception as exc:
            raise EncryptionError(f"Decryption failed: {exc}") from exc
        return plaintext_bytes.decode("utf-8")

    # ------------------------------------------------------------------
    # Legacy chunk decryption (V1 / pre-HKDF)
    # ------------------------------------------------------------------

    def decrypt_chunk_legacy(self, data: str) -> str:
        """Decrypt legacy chunk data. Dispatches by prefix."""
        if data.startswith("%="):
            raise EncryptionError("HKDF data passed to legacy decrypt")
        if data.startswith("%~"):
            raise EncryptionError("V3 encryption not supported")
        if data.startswith("%"):
            return self._decrypt_pre_hkdf(data)
        if data.startswith("["):
            return self._decrypt_v1_json(data)
        raise EncryptionError(f"Unknown legacy format: {data[:10]!r}")

    def _decrypt_pre_hkdf(self, data: str) -> str:
        if len(data) < 65:
            raise EncryptionError("Pre-HKDF payload too short")
        try:
            iv = bytes.fromhex(data[1:33])
            salt = bytes.fromhex(data[33:65])
            ct_b64 = data[65:]
            ct = base64.b64decode(ct_b64)
        except (ValueError, Exception) as e:
            raise EncryptionError(f"Malformed pre-HKDF payload: {e}") from e
        for auto_calc in (True, False):
            try:
                key = _legacy_derive_key(self._passphrase, salt, auto_calc)
                aesgcm = AESGCM(key)
                return aesgcm.decrypt(iv, ct, None).decode("utf-8")
            except Exception:
                if not auto_calc:
                    raise EncryptionError("Decryption failed — wrong passphrase or corrupted data")
        raise EncryptionError("Decryption failed")

    def _decrypt_v1_json(self, data: str) -> str:
        try:
            parts = json.loads(data)
        except json.JSONDecodeError as e:
            raise EncryptionError(f"Invalid V1 JSON: {e}") from e
        if not isinstance(parts, list) or len(parts) != 3:
            raise EncryptionError("V1 JSON array must have exactly 3 elements")
        ct_b64, iv_hex, salt_hex = parts
        try:
            ct = base64.b64decode(ct_b64)
            iv = bytes.fromhex(iv_hex)
            salt = bytes.fromhex(salt_hex)
        except (ValueError, Exception) as e:
            raise EncryptionError(f"Malformed V1 JSON payload: {e}") from e
        for auto_calc in (True, False):
            try:
                key = _legacy_derive_key(self._passphrase, salt, auto_calc)
                aesgcm = AESGCM(key)
                plaintext_bytes = aesgcm.decrypt(iv, ct, None)
                return json.loads(plaintext_bytes.decode("utf-8"))
            except Exception:
                if not auto_calc:
                    raise EncryptionError("Decryption failed — wrong passphrase or corrupted data")
        raise EncryptionError("Decryption failed")

    # ------------------------------------------------------------------
    # Metadata encryption
    # ------------------------------------------------------------------

    def encrypt_metadata(self, props: dict) -> str:
        """Serialize *props* to compact JSON, encrypt it, and prepend ``/\\:``."""
        serialized = json.dumps(props, separators=(",", ":"))
        encrypted = self.encrypt_chunk(serialized)
        return ENCRYPTED_META_PREFIX + encrypted

    def decrypt_metadata(self, path: str) -> dict:
        """Strip ``/\\:``, decrypt, and JSON-parse the metadata dict."""
        if not path.startswith(ENCRYPTED_META_PREFIX):
            raise EncryptionError(
                f"Expected metadata prefix '{ENCRYPTED_META_PREFIX}', got: {path[:5]!r}"
            )
        encrypted = path[len(ENCRYPTED_META_PREFIX):]
        plaintext = self.decrypt_chunk(encrypted)
        try:
            return json.loads(plaintext)
        except json.JSONDecodeError as e:
            raise EncryptionError(f"Decrypted metadata is not valid JSON: {e}") from e

    # ------------------------------------------------------------------
    # Eden encryption
    # ------------------------------------------------------------------

    def encrypt_eden(self, eden: dict) -> dict:
        """Encrypt an eden dict.

        Returns an empty dict for empty input; otherwise wraps the encrypted
        JSON under the ``h:++encrypted-hkdf`` key.
        """
        if not eden:
            return {}
        serialized = json.dumps(eden, separators=(",", ":"))
        encrypted = self.encrypt_chunk(serialized)
        return {
            EDEN_ENCRYPTED_KEY_HKDF: {
                "data": encrypted,
                "epoch": 999999,
            }
        }

    def decrypt_eden(self, eden: dict) -> dict:
        """Decrypt an eden dict.

        - Empty → empty.
        - Contains ``h:++encrypted-hkdf`` → decrypt and JSON-parse.
        - No encrypted key → return as-is.
        """
        if not eden:
            return {}
        if EDEN_ENCRYPTED_KEY_HKDF in eden:
            encrypted = eden[EDEN_ENCRYPTED_KEY_HKDF]["data"]
            plaintext = self.decrypt_chunk(encrypted)
            return json.loads(plaintext)
        return eden

    # ------------------------------------------------------------------
    # Strict-mode validation
    # ------------------------------------------------------------------

    def is_encrypted_chunk(self, doc: dict) -> bool:
        """Return True if *doc* has an encrypted-chunk ID (``h:+`` prefix)."""
        return doc.get("_id", "").startswith("h:+")

    def is_obfuscated_entry(self, doc: dict) -> bool:
        """Return True if *doc* has an obfuscated file ID (``f:`` prefix)."""
        return doc.get("_id", "").startswith("f:")

    def validate_chunk_doc(self, doc: dict) -> None:
        """Assert *doc* is either syncinfo or has an ``h:+``-prefixed ID.

        Raises :class:`EncryptionError` if the document looks unencrypted when
        a passphrase is configured.
        """
        doc_id = doc.get("_id", "")
        if doc_id == "syncinfo":
            return
        if not doc_id.startswith("h:+"):
            raise EncryptionError(
                f"Expected encrypted chunk ID (h:+...) but got: {doc_id!r}"
            )

    def validate_file_doc(self, doc: dict) -> None:
        """Assert *doc* is either syncinfo or has an ``f:``-prefixed ID.

        Raises :class:`EncryptionError` if the document is not obfuscated when
        a passphrase is configured.
        """
        doc_id = doc.get("_id", "")
        if doc_id == "syncinfo":
            return
        if not doc_id.startswith("f:"):
            raise EncryptionError(
                f"Expected obfuscated file ID (f:...) but got: {doc_id!r}"
            )

    # ------------------------------------------------------------------
    # Hash and obfuscated doc-ID generation
    # ------------------------------------------------------------------

    @staticmethod
    def _hash_string(key: str) -> str:
        """SHA-256 hex digest of *key* encoded as UTF-8.

        Matches LiveSync's ``hashString`` which always re-hashes the original
        buffer (loop is effectively a single hash).
        """
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def generate_obfuscated_doc_id(self, vault_path: str) -> str:
        """Generate the CouchDB document ID for an obfuscated (``f:``) entry.

        Algorithm mirrors LiveSync's ``generateFileId``:
        1. Lowercase the path.
        2. Use lowercased path as ``filename`` (for hashing).
        3. Copy to ``x``; if ``x`` starts with ``_``, prepend ``/``.
        4. Extract a colon-prefix from ``x`` (everything up to and including
           the first ``:``, if present).
        5. Hash the passphrase, then hash ``"{hashed_passphrase}:{filename}"``.
        6. Return ``"{colon_prefix}f:{hex_digest}"``.
        """
        filename = vault_path.lower()
        x = filename
        if x.startswith("_"):
            x = "/" + x

        # Extract colon prefix (e.g. "prefix:" → colon_prefix="prefix:")
        colon_index = x.find(":")
        if colon_index != -1:
            colon_prefix = x[: colon_index + 1]
        else:
            colon_prefix = ""

        hashed_passphrase = self._hash_string(self._passphrase)
        combined = f"{hashed_passphrase}:{filename}"
        hex_digest = self._hash_string(combined)
        return f"{colon_prefix}f:{hex_digest}"


# ---------------------------------------------------------------------------
# Module-level helpers (no passphrase / no handler)
# ---------------------------------------------------------------------------


LEGACY_DEFAULT_ITERATIONS = 100_000


def _legacy_iteration_count(passphrase: str, auto_calculate: bool) -> int:
    if not auto_calculate:
        return LEGACY_DEFAULT_ITERATIONS
    passphrase_len = 15 - len(passphrase)
    return max(0, passphrase_len) * 1000 + 121 - passphrase_len


def _legacy_derive_key(passphrase: str, salt: bytes, auto_calculate: bool) -> bytes:
    digest = hashlib.sha256(passphrase.encode("utf-8")).digest()
    iterations = _legacy_iteration_count(passphrase, auto_calculate)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(digest)


def encrypt_legacy_pre_hkdf(plaintext: str, passphrase: str) -> str:
    """Test helper: encrypt in pre-HKDF format %<hex_iv><hex_salt><base64_ct>."""
    iv = os.urandom(16)
    salt = os.urandom(16)
    key = _legacy_derive_key(passphrase, salt, auto_calculate=False)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(iv, plaintext.encode("utf-8"), None)
    return "%" + iv.hex() + salt.hex() + base64.b64encode(ct).decode("ascii")


def encrypt_legacy_v1_json(plaintext: str, passphrase: str) -> str:
    """Test helper: encrypt in V1 JSON format ["base64_ct","hex_iv","hex_salt"]."""
    iv = os.urandom(16)
    salt = os.urandom(16)
    key = _legacy_derive_key(passphrase, salt, auto_calculate=False)
    aesgcm = AESGCM(key)
    json_str = json.dumps(plaintext)
    ct = aesgcm.encrypt(iv, json_str.encode("utf-8"), None)
    ct_b64 = base64.b64encode(ct).decode("ascii")
    return f'["{ct_b64}","{iv.hex()}","{salt.hex()}"]'


SYNC_PARAMS_DOC_ID = "_local/obsidian_livesync_sync_parameters"


async def fetch_pbkdf2_salt(http_client) -> bytes:
    resp = await http_client.get(f"/{SYNC_PARAMS_DOC_ID}")
    if resp.status_code != 200:
        raise EncryptionError(
            f"Could not fetch sync parameters from CouchDB (status {resp.status_code}). Is E2EE enabled on this vault?"
        )
    doc = resp.json()
    salt_b64 = doc.get("pbkdf2salt")
    if not salt_b64:
        raise EncryptionError("Sync parameters document missing 'pbkdf2salt' field")
    try:
        salt = base64.b64decode(salt_b64)
    except Exception as e:
        raise EncryptionError(f"Invalid base64 in pbkdf2salt: {e}") from e
    if len(salt) != PBKDF2_SALT_LENGTH:
        raise EncryptionError(f"PBKDF2 salt is {len(salt)} bytes, expected {PBKDF2_SALT_LENGTH}")
    return salt


def detect_encryption_version(data: str) -> str:
    """Detect encryption version from data prefix.
    Returns: 'hkdf', 'pre_hkdf', 'v1_json', 'v3', or 'unencrypted'.
    """
    if data.startswith("%="):
        return "hkdf"
    if data.startswith("%~"):
        return "v3"
    if data.startswith("%"):
        return "pre_hkdf"
    if data.startswith("["):
        return "v1_json"
    return "unencrypted"


def validate_no_encryption(doc: dict) -> None:
    """Assert that *doc* is not encrypted when no passphrase is configured.

    Raises :class:`EncryptionError` if the document ID indicates it was
    encrypted or obfuscated by LiveSync.
    """
    doc_id = doc["_id"]
    if doc_id == "syncinfo":
        return
    if doc_id.startswith("h:+") or doc_id.startswith("f:"):
        raise EncryptionError(
            f"No passphrase configured but found encrypted document: {doc_id}"
        )
