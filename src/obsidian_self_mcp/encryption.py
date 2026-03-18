"""E2EE encryption support for Obsidian Self MCP.

Implements the same encryption scheme as obsidian-livesync:
- V2 / HKDF-based chunk encryption (AES-256-GCM with per-chunk derived keys)
- Metadata encryption
- Eden dict encryption
"""

from __future__ import annotations

import base64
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
        return json.loads(plaintext)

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
