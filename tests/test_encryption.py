"""Tests for E2EE encryption support."""

import importlib
import os
import pytest


class TestConfig:
    def test_passphrase_from_env(self, monkeypatch):
        monkeypatch.setenv("OBSIDIAN_COUCH_PASSPHRASE", "test-pass")
        from obsidian_self_mcp.config import Config
        config = Config(
            couch_url="http://localhost:5984",
            couch_user="user",
            couch_pass="pass",
            passphrase=os.environ.get("OBSIDIAN_COUCH_PASSPHRASE"),
        )
        assert config.passphrase == "test-pass"

    def test_passphrase_none_when_not_set(self, monkeypatch):
        monkeypatch.delenv("OBSIDIAN_COUCH_PASSPHRASE", raising=False)
        monkeypatch.delenv("COUCHDB_PASSPHRASE", raising=False)
        import obsidian_self_mcp.config as config_module
        importlib.reload(config_module)
        Config = config_module.Config
        config = Config(
            couch_url="http://localhost:5984",
            couch_user="user",
            couch_pass="pass",
        )
        assert config.passphrase is None


# ---------------------------------------------------------------------------
# Task 3: Core V2 HKDF encryption
# ---------------------------------------------------------------------------

import base64
from obsidian_self_mcp.encryption import E2EEHandler, EncryptionError


@pytest.fixture
def handler():
    return E2EEHandler(passphrase="test-passphrase", pbkdf2_salt=b"\x00" * 32)


class TestE2EEHandlerV2:
    def test_encrypt_chunk_produces_prefixed_base64(self, handler):
        result = handler.encrypt_chunk("hello world")
        assert result.startswith("%=")
        payload = result[2:]
        decoded = base64.b64decode(payload)
        assert len(decoded) >= 61  # 12 IV + 32 HKDF salt + at least 1 byte ciphertext + 16 tag

    def test_decrypt_chunk_round_trip(self, handler):
        plaintext = "hello world \u2014 with unicode: \u65e5\u672c\u8a9e"
        encrypted = handler.encrypt_chunk(plaintext)
        decrypted = handler.decrypt_chunk(encrypted)
        assert decrypted == plaintext

    def test_decrypt_chunk_wrong_passphrase_raises(self, handler):
        encrypted = handler.encrypt_chunk("secret data")
        wrong_handler = E2EEHandler(passphrase="wrong-passphrase", pbkdf2_salt=b"\x00" * 32)
        with pytest.raises(EncryptionError):
            wrong_handler.decrypt_chunk(encrypted)

    def test_decrypt_chunk_corrupted_data_raises(self, handler):
        # Too short to contain IV + HKDF salt + any ciphertext
        short_payload = base64.b64encode(b"\x00" * 10).decode()
        with pytest.raises(EncryptionError):
            handler.decrypt_chunk("%=" + short_payload)

    def test_encrypt_chunk_different_each_time(self, handler):
        text = "same plaintext"
        enc1 = handler.encrypt_chunk(text)
        enc2 = handler.encrypt_chunk(text)
        assert enc1 != enc2


# ---------------------------------------------------------------------------
# Task 4: Metadata encryption/decryption
# ---------------------------------------------------------------------------

class TestMetadataEncryption:
    def test_encrypt_metadata_produces_prefixed_string(self, handler):
        props = {"path": "Notes/test.md", "mtime": 1234567890}
        result = handler.encrypt_metadata(props)
        assert result.startswith("/\\:")
        inner = result[3:]
        assert inner.startswith("%=")

    def test_decrypt_metadata_round_trip(self, handler):
        props = {
            "path": "Notes/test.md",
            "mtime": 1234567890,
            "ctime": 1234567800,
            "size": 512,
            "children": ["child1", "child2"],
        }
        encrypted = handler.encrypt_metadata(props)
        decrypted = handler.decrypt_metadata(encrypted)
        assert decrypted == props

    def test_decrypt_metadata_without_prefix_raises(self, handler):
        # Pass a plain encrypted chunk without the /\: prefix
        encrypted_chunk = handler.encrypt_chunk('{"key": "value"}')
        with pytest.raises(EncryptionError):
            handler.decrypt_metadata(encrypted_chunk)


# ---------------------------------------------------------------------------
# Task 5: Eden encryption/decryption
# ---------------------------------------------------------------------------

class TestEdenEncryption:
    def test_encrypt_eden_produces_hkdf_key(self, handler):
        eden = {"someKey": "someValue", "otherKey": 42}
        result = handler.encrypt_eden(eden)
        assert "h:++encrypted-hkdf" in result
        assert "data" in result["h:++encrypted-hkdf"]
        assert result["h:++encrypted-hkdf"]["data"].startswith("%=")
        assert result["h:++encrypted-hkdf"]["epoch"] == 999999

    def test_decrypt_eden_round_trip(self, handler):
        eden = {"key1": "value1", "key2": [1, 2, 3]}
        encrypted = handler.encrypt_eden(eden)
        decrypted = handler.decrypt_eden(encrypted)
        assert decrypted == eden

    def test_decrypt_eden_empty_returns_empty(self, handler):
        assert handler.decrypt_eden({}) == {}

    def test_decrypt_eden_no_encrypted_key_returns_as_is(self, handler):
        plain = {"plainKey": "plainValue"}
        assert handler.decrypt_eden(plain) == plain

    def test_encrypt_eden_empty_returns_empty(self, handler):
        assert handler.encrypt_eden({}) == {}


# ---------------------------------------------------------------------------
# Task 6: Strict mode validation and document detection
# ---------------------------------------------------------------------------

from obsidian_self_mcp.encryption import validate_no_encryption


class TestValidation:
    def test_is_encrypted_chunk_true(self, handler):
        doc = {"_id": "h:+somehash"}
        assert handler.is_encrypted_chunk(doc) is True

    def test_is_encrypted_chunk_false(self, handler):
        doc = {"_id": "someregularid"}
        assert handler.is_encrypted_chunk(doc) is False

    def test_is_obfuscated_entry_true(self, handler):
        doc = {"_id": "f:somehash"}
        assert handler.is_obfuscated_entry(doc) is True

    def test_is_obfuscated_entry_false(self, handler):
        doc = {"_id": "someregularid"}
        assert handler.is_obfuscated_entry(doc) is False

    def test_validate_unencrypted_chunk_with_passphrase_raises(self, handler):
        doc = {"_id": "not-an-h-plus-doc"}
        with pytest.raises(EncryptionError):
            handler.validate_chunk_doc(doc)

    def test_validate_encrypted_chunk_with_passphrase_ok(self, handler):
        doc = {"_id": "h:+somehash"}
        handler.validate_chunk_doc(doc)  # should not raise

    def test_validate_unencrypted_file_doc_with_passphrase_raises(self, handler):
        doc = {"_id": "not-an-f-colon-doc"}
        with pytest.raises(EncryptionError):
            handler.validate_file_doc(doc)

    def test_validate_obfuscated_file_doc_ok(self, handler):
        doc = {"_id": "f:somehash"}
        handler.validate_file_doc(doc)  # should not raise

    def test_validate_syncinfo_skipped(self, handler):
        doc = {"_id": "syncinfo"}
        handler.validate_chunk_doc(doc)   # should not raise
        handler.validate_file_doc(doc)    # should not raise

    def test_validate_no_handler_encrypted_chunk_raises(self):
        doc = {"_id": "h:+somehash"}
        with pytest.raises(EncryptionError):
            validate_no_encryption(doc)

    def test_validate_no_handler_unencrypted_ok(self):
        doc = {"_id": "normalid"}
        validate_no_encryption(doc)  # should not raise

    def test_validate_no_handler_obfuscated_raises(self):
        doc = {"_id": "f:somehash"}
        with pytest.raises(EncryptionError):
            validate_no_encryption(doc)


# ---------------------------------------------------------------------------
# Task 7: hashString and f: document ID generation
# ---------------------------------------------------------------------------

import hashlib
from obsidian_self_mcp.encryption import E2EEHandler


class TestHashAndDocID:
    def test_hash_string_is_sha256_of_utf8(self, handler):
        key = "test-key"
        expected = hashlib.sha256(key.encode("utf-8")).hexdigest()
        assert handler._hash_string(key) == expected

    def test_hash_string_same_regardless_of_length(self, handler):
        for key in ["a", "ab", "a" * 100]:
            expected = hashlib.sha256(key.encode("utf-8")).hexdigest()
            assert handler._hash_string(key) == expected

    def test_generate_obfuscated_doc_id_basic(self, handler):
        result = handler.generate_obfuscated_doc_id("Notes/test.md")
        assert result.startswith("f:")

    def test_generate_obfuscated_doc_id_underscore_path(self, handler):
        result = handler.generate_obfuscated_doc_id("_underscore/test.md")
        # No colon prefix extracted, still starts with f:
        assert result.startswith("f:")

    def test_generate_obfuscated_doc_id_deterministic(self, handler):
        path = "Notes/SomeNote.md"
        result1 = handler.generate_obfuscated_doc_id(path)
        result2 = handler.generate_obfuscated_doc_id(path)
        assert result1 == result2

    def test_generate_obfuscated_doc_id_case_insensitive(self, handler):
        result_upper = handler.generate_obfuscated_doc_id("Notes/Test.md")
        result_lower = handler.generate_obfuscated_doc_id("notes/test.md")
        assert result_upper == result_lower


# ---------------------------------------------------------------------------
# Task 8: Version detection
# ---------------------------------------------------------------------------

from obsidian_self_mcp.encryption import detect_encryption_version


class TestLegacyDecryption:
    def test_detect_encryption_version_hkdf(self):
        assert detect_encryption_version("%=abc") == "hkdf"

    def test_detect_encryption_version_pre_hkdf(self):
        data = "%" + "a" * 64 + "data"
        assert detect_encryption_version(data) == "pre_hkdf"

    def test_detect_encryption_version_v1_json(self):
        assert detect_encryption_version('["data","iv","salt"]') == "v1_json"

    def test_detect_encryption_version_v3_rejected(self):
        assert detect_encryption_version("%~something") == "v3"

    def test_detect_encryption_version_unencrypted(self):
        assert detect_encryption_version("plain text") == "unencrypted"


# ---------------------------------------------------------------------------
# Task 8b: Legacy V1/pre-HKDF chunk decryption
# ---------------------------------------------------------------------------

from obsidian_self_mcp.encryption import encrypt_legacy_pre_hkdf, encrypt_legacy_v1_json


class TestLegacyDecryptionImpl:
    def test_decrypt_pre_hkdf_round_trip(self, handler):
        plaintext = "hello legacy pre-hkdf"
        encrypted = encrypt_legacy_pre_hkdf(plaintext, "test-passphrase")
        assert encrypted.startswith("%")
        assert not encrypted.startswith("%=")
        decrypted = handler.decrypt_chunk_legacy(encrypted)
        assert decrypted == plaintext

    def test_decrypt_v1_json_round_trip(self, handler):
        plaintext = "hello legacy v1 json"
        encrypted = encrypt_legacy_v1_json(plaintext, "test-passphrase")
        assert encrypted.startswith("[")
        decrypted = handler.decrypt_chunk_legacy(encrypted)
        assert decrypted == plaintext

    def test_decrypt_legacy_wrong_passphrase_raises(self):
        encrypted = encrypt_legacy_pre_hkdf("secret", "correct-passphrase")
        wrong_handler = E2EEHandler(passphrase="wrong-passphrase", pbkdf2_salt=b"\x00" * 32)
        with pytest.raises(EncryptionError):
            wrong_handler.decrypt_chunk_legacy(encrypted)

    def test_decrypt_v3_raises(self, handler):
        with pytest.raises(EncryptionError):
            handler.decrypt_chunk_legacy("%~something")


# ---------------------------------------------------------------------------
# Task 9: Encrypted chunk ID generation
# ---------------------------------------------------------------------------

from obsidian_self_mcp.utils import generate_encrypted_chunk_id


class TestEncryptedChunkID:
    def test_generate_encrypted_chunk_id_has_prefix(self):
        result = generate_encrypted_chunk_id("some content")
        assert result.startswith("h:+")

    def test_generate_encrypted_chunk_id_deterministic(self):
        content = "same content"
        assert generate_encrypted_chunk_id(content) == generate_encrypted_chunk_id(content)

    def test_generate_encrypted_chunk_id_different_content(self):
        id1 = generate_encrypted_chunk_id("content A")
        id2 = generate_encrypted_chunk_id("content B")
        assert id1 != id2


# ---------------------------------------------------------------------------
# Task 10: PBKDF2 salt fetching from CouchDB
# ---------------------------------------------------------------------------

import base64 as _base64
from unittest.mock import AsyncMock, MagicMock
from obsidian_self_mcp.encryption import fetch_pbkdf2_salt


class TestSaltFetching:
    @pytest.mark.asyncio
    async def test_fetch_pbkdf2_salt_success(self):
        salt_bytes = b"\xab" * 32
        salt_b64 = _base64.b64encode(salt_bytes).decode("ascii")
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"pbkdf2salt": salt_b64}
        mock_client = AsyncMock()
        mock_client.get.return_value = mock_resp
        result = await fetch_pbkdf2_salt(mock_client)
        assert result == salt_bytes
        assert len(result) == 32

    @pytest.mark.asyncio
    async def test_fetch_pbkdf2_salt_not_found_raises(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 404
        mock_client = AsyncMock()
        mock_client.get.return_value = mock_resp
        with pytest.raises(EncryptionError):
            await fetch_pbkdf2_salt(mock_client)
