# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `ntap-lifs --watch` shows alert times on screen in 12-hour format, like the rest of the
  dashboard; the `--log` file keeps its sortable 24-hour timestamps.

### Fixed

- A credential prompt that reaches end of input (empty stdin, or NUL on Windows,
  which reports itself as a terminal) now stops with the "no credentials" message
  and exit code 2 instead of an `EOFError` traceback.

### Added

- README screenshots of both tools, generated from sample data by
  `docs/make_screenshots.py`.
- CI on Linux, macOS and Windows with Python 3.11 to 3.15, plus a newest-dependencies run.
- `ntap-bw`: live port and SnapMirror throughput dashboard over the ONTAP REST API.
  Watches every port that is up (except the cluster interconnect) unless `--ports` is
  given; `--include-cluster` adds the interconnect ports.
- `ntap-lifs`: LIF reachability check over SSH with one-shot, JSON and `--watch` modes.
- Shared credential lookup: `--secret-path`/`ONTAP_SECRET_PATH` (KV v2 secrets
  manager, `{cluster}` placeholder), `--user`/`ONTAP_USER` with `ONTAP_PASSWORD`, or a
  prompt.
- `ntap-bw` checks the cluster's HTTPS certificate by default; `--ca-bundle` and
  `--insecure` options.
- `ntap-lifs` checks SSH host keys against known_hosts, trusting and recording new
  clusters (`--strict-host-key` refuses them; `--known-hosts` picks the file).
- `ntap-lifs` config file settings `host` and `secret_path`.
- Pinned dependencies, offline test suite, gitleaks pre-commit hook.
