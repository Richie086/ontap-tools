# ontap-tools

[![tests](https://github.com/Richie086/ontap-tools/actions/workflows/tests.yml/badge.svg)](https://github.com/Richie086/ontap-tools/actions/workflows/tests.yml)

Two read-only command-line tools for watching the network side of a NetApp ONTAP
cluster:

| Command     | What it does |
|-------------|--------------|
| `ntap-bw`   | Live throughput dashboard over the ONTAP REST API: read/write rate of each network port on every node (bars against link speed, sparklines, peaks), plus the state and transfer rate of every SnapMirror relationship the cluster is the destination of. Prints average and peak rates when you stop it. |
| `ntap-lifs` | Reachability check of every LIF over SSH: admin/oper state, home port, interface-group member ports, `network ping` sourced from each LIF (including 8972-byte do-not-fragment pings for jumbo-frame LIFs and cluster-interconnect pings), and ICMP/TCP checks from your machine. Lists recent LACP events. One-shot, JSON, or a `--watch` dashboard that alerts on changes. |

### ntap-bw: live port and SnapMirror throughput

![ntap-bw: per-node port read/write rates with bars, trends and peaks, SnapMirror transfers, and the run summary](docs/images/ntap-bw.svg)

### ntap-lifs: one-shot LIF check

![ntap-lifs: every LIF with state, home, interface group, ping, jumbo-frame and local checks, plus problems and LACP events](docs/images/ntap-lifs.svg)

### ntap-lifs --watch: live dashboard with change alerts

![ntap-lifs --watch: the LIF table refreshed every pass, a countdown to the next pass, and recent alerts](docs/images/ntap-lifs-watch.svg)

The screenshots use sample data (example names and documentation IP ranges), rendered
through the tools' own display code by `docs/make_screenshots.py`.

Neither tool changes anything on the cluster: `ntap-bw` only sends `GET` requests and
`ntap-lifs` only runs `show` and `network ping` commands. Log in with an account that
has ONTAP's built-in `readonly` role.

## Requirements

- Python 3.11 or later
- ONTAP 9.8 or later for `ntap-bw` (port throughput counters in the REST API)
- HTTPS (443) to the cluster management LIF for `ntap-bw`, SSH (22) for `ntap-lifs`

## Install

Into a virtual environment, with the pinned dependency versions:

```bash
git clone https://github.com/Richie086/ontap-tools.git
cd ontap-tools
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-deps .
```

Or as isolated commands with [pipx](https://pipx.pypa.io/):

```bash
pipx install git+https://github.com/Richie086/ontap-tools.git
```

## A read-only ONTAP account

Create a dedicated login with the built-in `readonly` role for HTTP (REST) and SSH,
on the cluster's admin SVM:

```bash
security login create -user-or-group-name ontap_ro -application http -authentication-method password -role readonly
security login create -user-or-group-name ontap_ro -application ssh -authentication-method password -role readonly
```

## Credentials

Both tools take credentials from the first source that applies:

1. `--secret-path PATH`: a KV version 2 secret with `username` and `password` fields
2. `--user NAME`: that user, password from `ONTAP_PASSWORD` or a prompt
3. `secret_path` in the `ntap-lifs` config file for that cluster
4. `ONTAP_SECRET_PATH`: like `--secret-path`, from the environment
5. `ONTAP_USER`: that user, password from `ONTAP_PASSWORD` or a prompt
6. an interactive prompt (in a terminal only)

A secret path is `MOUNT/PATH` and may contain `{cluster}`, which is replaced by the
cluster's short name (first DNS label, lower case). The secrets manager is reached at
`VAULT_ADDR` with `VAULT_TOKEN` or `~/.vault-token`; `VAULT_NAMESPACE` and
`VAULT_CACERT` are honoured when set. An optional `host` field in the secret overrides
the address to connect to.

```bash
export VAULT_ADDR=https://secrets.example.com:8200
export ONTAP_SECRET_PATH='secret/ontap/{cluster}-readonly'
ntap-bw cluster1.example.com
```

See [.env.example](.env.example) for every variable.

## Usage

### ntap-bw

```bash
ntap-bw cluster1.example.com                                   # every port that is up
ntap-bw cluster1.example.com --ports a0a,a0a-100 --interval 2  # chosen ports, faster
ntap-bw cluster1.example.com --count 12                        # 12 readings, then stop
```

Without `--ports` it watches every port that is up except the cluster interconnect
(`--include-cluster` adds those). Run it against the SnapMirror **destination** to see
transfer rates. The HTTPS certificate is checked against the system CA store, or
`--ca-bundle FILE`; `--insecure` turns the check off, for trusted networks only.
`ntap-bw --help` has the full description.

### ntap-lifs

```bash
ntap-lifs cluster1.example.com                      # full check, exit 1 if anything FAILs
ntap-lifs cluster1.example.com --json               # machine-readable
ntap-lifs cluster1.example.com --no-local           # only checks from inside ONTAP
ntap-lifs cluster1.example.com --probe 192.0.2.0/24=192.0.2.20 --strict
ntap-lifs cluster1.example.com --watch --interval 30 --log lifs.log --notify-cmd notify-send
```

Per-cluster settings (probe targets, jumbo-frame hosts, subnets not routed to your
machine, ports known to be down, short SVM names) go in a TOML file:
`--config FILE`, else `$NTAP_LIFS_CONFIG`, else `~/.config/ontap-tools/lifs.toml`.
Start from [examples/lifs.example.toml](examples/lifs.example.toml) and keep your real
copy out of version control.

SSH host keys are checked against `~/.ssh/known_hosts` (or `--known-hosts FILE`). A
cluster seen for the first time is trusted and its key recorded, like OpenSSH's
`StrictHostKeyChecking=accept-new`; `--strict-host-key` refuses unknown clusters
instead. A changed key is always refused.

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

The tests are offline: they never contact a cluster or a secrets manager.

GitHub Actions runs them on Linux, macOS and Windows with Python 3.11 to 3.15
(pinned dependencies), smoke-tests both installed commands, and runs them once more
against the newest dependency releases.

## Screenshots

The images in `docs/images/` are generated, never captured from a real cluster.
Regenerate them after changing the display:

```bash
.venv/bin/python -X utf8 docs/make_screenshots.py
```

## Secret scanning

Commits are scanned with [gitleaks](https://github.com/gitleaks/gitleaks) through
[pre-commit](https://pre-commit.com/):

```bash
pre-commit install
```

## License

No license is granted: the code is public to read, but all rights are reserved.
