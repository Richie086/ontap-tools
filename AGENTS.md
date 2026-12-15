# Repository Guidance

## Layout

- `src/ontap_tools/bw.py`: `ntap-bw`, the REST throughput dashboard.
- `src/ontap_tools/lifs.py`: `ntap-lifs`, the SSH LIF reachability check.
- `src/ontap_tools/creds.py`: credential lookup shared by both commands.
- `examples/lifs.example.toml`: documented example of the `ntap-lifs` config file.
- `tests/`: offline unit tests.
- `docs/make_screenshots.py`: renders `docs/images/*.svg` from sample data; rerun it after
  display changes. Never replace these images with captures from a real cluster.

## Setup and tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pip install --no-deps -e .
.venv/bin/python -m pytest
```

Tests must stay offline: never connect to a cluster or a secrets manager from a test;
monkeypatch the network calls instead.

## Live commands

- `ntap-bw` and `ntap-lifs` contact a real cluster. They are read-only (REST `GET`;
  CLI `show` and `network ping`), but still only run them against a cluster when asked.
- Keep them read-only: do not add REST methods other than `GET` to `bw.Rest`, or CLI
  commands that change state to `lifs.Ontap`.
- `ntap-lifs` appends new SSH host keys to `~/.ssh/known_hosts` by default; pass
  `--known-hosts` with a temporary file when testing.

## Credentials

Read at runtime only, from (in order) `--secret-path`, `--user`, the config file's
`secret_path`, `ONTAP_SECRET_PATH`, `ONTAP_USER`/`ONTAP_PASSWORD`, or a prompt. The
secrets manager is reached with `VAULT_ADDR` and `VAULT_TOKEN` or `~/.vault-token`.
Variable names are listed in `.env.example`; never commit values.

## Data handling

- Never commit credentials, tokens, real cluster names, internal addresses, or
  output captured from a real cluster. Use `example.com`/`example.test` names and the
  documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24.
- Real `ntap-lifs` config files list internal addresses; keep them outside the repo.
- Update `README.md` and `CHANGELOG.md` with any user-visible change.
