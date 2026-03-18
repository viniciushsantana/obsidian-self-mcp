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
