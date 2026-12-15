"""Offline tests for credential lookup. Nothing here contacts a secrets manager."""
import io
import json

import pytest

from ontap_tools import creds

ENV = ("ONTAP_SECRET_PATH", "ONTAP_USER", "ONTAP_PASSWORD", "VAULT_ADDR", "VAULT_TOKEN",
       "VAULT_NAMESPACE", "VAULT_CACERT")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))          # no ~/.vault-token from the real user
    monkeypatch.setattr(creds.sys.stdin, "isatty", lambda: False)


@pytest.fixture
def fake_secret(monkeypatch):
    seen = []

    def read_secret(path, timeout=10):
        seen.append(path)
        return {"username": "ro", "password": "pw", "host": "10.0.0.5"} if "h" in path \
            else {"username": "ro", "password": "pw"}

    monkeypatch.setattr(creds, "read_secret", read_secret)
    return seen


def test_short_name():
    assert creds.short_name("Cluster1.Example.com") == "cluster1"
    assert creds.short_name("cluster1") == "cluster1"
    assert creds.short_name("192.0.2.10") == "192.0.2.10"


def test_expand_path_and_kv2_url():
    assert creds.expand_path("secret/ontap/{cluster}-ro", "C1.example.com") == "secret/ontap/c1-ro"
    assert creds.kv2_url("https://sm:8200/", "secret/ontap/c1") == \
        "https://sm:8200/v1/secret/data/ontap/c1"
    with pytest.raises(creds.CredentialError):
        creds.kv2_url("https://sm", "nomount")


def test_flag_secret_path_wins(monkeypatch, fake_secret):
    monkeypatch.setenv("ONTAP_USER", "envuser")
    monkeypatch.setenv("ONTAP_PASSWORD", "envpw")
    c = creds.get_credentials("c1", secret_path="kv/{cluster}", user="flaguser")
    assert fake_secret == ["kv/c1"] and c.username == "ro" and c.host is None


def test_flag_user_beats_profile_and_env_secret_path(monkeypatch, fake_secret):
    monkeypatch.setenv("ONTAP_SECRET_PATH", "kv/env")
    monkeypatch.setenv("ONTAP_PASSWORD", "envpw")
    c = creds.get_credentials("c1", user="flaguser", default_secret_path="kv/profile")
    assert fake_secret == [] and (c.username, c.password) == ("flaguser", "envpw")


def test_profile_path_beats_env_path(monkeypatch, fake_secret):
    monkeypatch.setenv("ONTAP_SECRET_PATH", "kv/env")
    creds.get_credentials("c1", default_secret_path="kv/profile")
    assert fake_secret == ["kv/profile"]


def test_env_path_then_env_user(monkeypatch, fake_secret):
    monkeypatch.setenv("ONTAP_SECRET_PATH", "kv/h/{cluster}")
    c = creds.get_credentials("c1.example.com")
    assert fake_secret == ["kv/h/c1"] and c.host == "10.0.0.5"
    monkeypatch.delenv("ONTAP_SECRET_PATH")
    monkeypatch.setenv("ONTAP_USER", "envuser")
    monkeypatch.setenv("ONTAP_PASSWORD", "envpw")
    assert creds.get_credentials("c1").username == "envuser"


def test_no_source_and_no_terminal_is_an_error():
    with pytest.raises(creds.CredentialError, match="no credentials"):
        creds.get_credentials("c1")
    with pytest.raises(creds.CredentialError, match="no password"):
        creds.get_credentials("c1", user="someone")


def test_password_is_not_in_repr():
    assert "s3cret" not in repr(creds.Credentials("u", "s3cret"))


def test_read_secret_needs_vault_addr_and_token(monkeypatch):
    with pytest.raises(creds.CredentialError, match="VAULT_ADDR"):
        creds.read_secret("secret/x/y")
    monkeypatch.setenv("VAULT_ADDR", "https://sm.example.test")
    with pytest.raises(creds.CredentialError, match="token"):
        creds.read_secret("secret/x/y")


def test_read_secret_parses_kv2(monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "https://sm.example.test")
    monkeypatch.setenv("VAULT_TOKEN", "t")
    monkeypatch.setenv("VAULT_NAMESPACE", "team")
    seen = {}

    def urlopen(req, timeout, context):
        seen["url"], seen["headers"] = req.full_url, dict(req.header_items())
        return io.BytesIO(json.dumps({"data": {"data": {"username": "u", "password": "p"}}}).encode())

    monkeypatch.setattr(creds.urllib.request, "urlopen", urlopen)
    assert creds.read_secret("secret/ontap/c1") == {"username": "u", "password": "p"}
    assert seen["url"] == "https://sm.example.test/v1/secret/data/ontap/c1"
    assert seen["headers"]["X-vault-token"] == "t"
    assert seen["headers"]["X-vault-namespace"] == "team"


def test_prompt_at_end_of_input_is_an_error_not_a_crash(monkeypatch):
    # Windows reports NUL as a terminal, so isatty() can be True with nothing to read.
    monkeypatch.setattr(creds.sys.stdin, "isatty", lambda: True)

    def eof(*args, **kwargs):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    monkeypatch.setattr(creds.getpass, "getpass", eof)
    with pytest.raises(creds.CredentialError, match="no credentials.*no input"):
        creds.get_credentials("c1")
    with pytest.raises(creds.CredentialError, match="no password.*no input"):
        creds.get_credentials("c1", user="someone")
