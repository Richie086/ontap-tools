"""Login credentials for the ONTAP tools.

Credentials are looked up in this order; the first source that applies wins:

  1. --secret-path PATH      read username/password from a KV v2 secrets manager
  2. --user NAME             that user; password from ONTAP_PASSWORD or a prompt
  3. a per-cluster default   (ntap-lifs config file: secret_path)
  4. ONTAP_SECRET_PATH       like --secret-path, from the environment
  5. ONTAP_USER              that user; password from ONTAP_PASSWORD or a prompt
  6. a prompt                username and password, in a terminal only

A secret path is MOUNT/PATH, e.g. "secret/ontap/cluster1-readonly", and may
contain "{cluster}", which is replaced by the cluster's short name. The secrets
manager is reached at VAULT_ADDR with VAULT_TOKEN or ~/.vault-token (plus
VAULT_NAMESPACE and VAULT_CACERT when set). The secret needs the fields
"username" and "password"; an optional "host" field overrides the address to
connect to.

Use an account with ONTAP's built-in "readonly" role: these tools never change
anything on the cluster.
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field

SECRET_PATH_ENV = "ONTAP_SECRET_PATH"
USER_ENV = "ONTAP_USER"
PASSWORD_ENV = "ONTAP_PASSWORD"


class CredentialError(RuntimeError):
    """No usable credentials; the message says what to set."""


@dataclass
class Credentials:
    username: str
    password: str = field(repr=False)
    host: str | None = None        # from the secret's "host" field, if any
    source: str = ""               # where the credentials came from, for display


def short_name(cluster: str) -> str:
    """'Cluster1.example.com' -> 'cluster1'; an IP address is returned unchanged."""
    cluster = cluster.strip()
    try:
        ipaddress.ip_address(cluster)
        return cluster
    except ValueError:
        return cluster.split(".")[0].lower()


def expand_path(template: str, cluster: str) -> str:
    return template.replace("{cluster}", short_name(cluster)).strip("/")


def kv2_url(addr: str, path: str) -> str:
    """'secret/ontap/x' -> '<addr>/v1/secret/data/ontap/x' (KV version 2 layout)."""
    mount, _, rest = path.strip("/").partition("/")
    if not mount or not rest:
        raise CredentialError(f"secret path {path!r} must be MOUNT/PATH, e.g. secret/ontap/cluster1")
    return f"{addr.rstrip('/')}/v1/{mount}/data/{rest}"


def _token() -> str:
    token = os.getenv("VAULT_TOKEN")
    if not token:
        token_path = os.path.expanduser("~/.vault-token")
        if os.path.exists(token_path):
            with open(token_path, encoding="utf-8") as f:
                token = f.read().strip()
    if not token:
        raise CredentialError("no secrets manager token: set VAULT_TOKEN or log in so that "
                              "~/.vault-token exists")
    return token


def read_secret(path: str, timeout: float = 10) -> dict:
    """The data of the KV v2 secret at path, which must hold username and password."""
    addr = os.getenv("VAULT_ADDR")
    if not addr:
        raise CredentialError("a secret path is set but VAULT_ADDR is not")
    url = kv2_url(addr, path)
    headers = {"X-Vault-Token": _token()}
    if os.getenv("VAULT_NAMESPACE"):
        headers["X-Vault-Namespace"] = os.environ["VAULT_NAMESPACE"]
    context = ssl.create_default_context(cafile=os.getenv("VAULT_CACERT") or None)
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            data = json.loads(resp.read().decode("utf-8"))["data"]["data"]
    except urllib.error.HTTPError as err:
        raise CredentialError(f"secrets manager {url}: HTTP {err.code} {err.reason}") from err
    except urllib.error.URLError as err:
        raise CredentialError(f"secrets manager {url}: {err.reason}") from err
    for key in ("username", "password"):
        if not data.get(key):
            raise CredentialError(f"secret {path} has no '{key}' field")
    return data


def _from_secret(path: str) -> Credentials:
    data = read_secret(path)
    return Credentials(data["username"], data["password"], data.get("host") or None,
                       f"secrets manager {path}")


def _ask(question: str, error: str, secret: bool = False) -> str:
    """Prompt for one value. End of input (empty stdin, or a device such as NUL on
    Windows that reports itself as a terminal) becomes a CredentialError, not a crash."""
    try:
        return getpass.getpass(question) if secret else input(question)
    except EOFError:
        print(file=sys.stderr)
        raise CredentialError(f"{error} (no input to prompt from)") from None


def _with_password(user: str, cluster: str, prompt: bool, source: str) -> Credentials:
    password = os.getenv(PASSWORD_ENV)
    if password:
        return Credentials(user, password, None, f"{source}, password from {PASSWORD_ENV}")
    no_password = f"no password for {user}: set {PASSWORD_ENV} or run in a terminal"
    if not (prompt and sys.stdin.isatty()):
        raise CredentialError(no_password)
    return Credentials(user, _ask(f"ONTAP password for {user}@{cluster}: ", no_password,
                                  secret=True), None, f"{source}, password prompted")


def get_credentials(cluster: str, secret_path: str | None = None, user: str | None = None,
                    default_secret_path: str | None = None, prompt: bool = True) -> Credentials:
    """Credentials for cluster, from the first source that applies (see the module doc)."""
    if secret_path:
        return _from_secret(expand_path(secret_path, cluster))
    if user:
        return _with_password(user, cluster, prompt, "--user")
    if default_secret_path:
        return _from_secret(expand_path(default_secret_path, cluster))
    if os.getenv(SECRET_PATH_ENV):
        return _from_secret(expand_path(os.environ[SECRET_PATH_ENV], cluster))
    if os.getenv(USER_ENV):
        return _with_password(os.environ[USER_ENV], cluster, prompt, USER_ENV)
    no_creds = (f"no credentials: use --secret-path or --user, or set "
                f"{SECRET_PATH_ENV}, or {USER_ENV} and {PASSWORD_ENV}")
    if not (prompt and sys.stdin.isatty()):
        raise CredentialError(no_creds)
    while not (name := _ask(f"ONTAP username for {cluster}: ", no_creds).strip()):
        pass
    return Credentials(name, _ask(f"ONTAP password for {name}@{cluster}: ", no_creds,
                                  secret=True), None, "prompt")


def add_credential_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("login (use an account with the readonly role)")
    g.add_argument("--secret-path", metavar="PATH",
                   help=f"KV v2 secret MOUNT/PATH holding username and password; "
                        f"'{{cluster}}' is replaced by the cluster's short name "
                        f"(default: ${SECRET_PATH_ENV})")
    g.add_argument("--user", metavar="NAME",
                   help=f"ONTAP user; the password comes from ${PASSWORD_ENV} or a prompt "
                        f"(default: ${USER_ENV})")


CREDENTIALS_HELP = f"""\
LOGIN
  Credentials come from the first of: --secret-path, --user, ${SECRET_PATH_ENV},
  ${USER_ENV} (password from ${PASSWORD_ENV} or a prompt), else a prompt.
  Secrets manager: VAULT_ADDR and VAULT_TOKEN or ~/.vault-token; the secret
  needs "username" and "password" fields. Use an ONTAP account with the
  built-in readonly role: nothing here changes the cluster.
"""
