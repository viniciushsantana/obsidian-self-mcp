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
