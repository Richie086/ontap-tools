"""
ntap-lifs
=============================================================================
Reachability check for every network interface (LIF) on a NetApp ONTAP
cluster, named on the command line. Read-only: logs in over SSH (use an
account with ONTAP's built-in `readonly` role) and only runs `show` and
`network ping` commands.

For EACH LIF it performs these checks:

  1. STATE  - admin and operational status are up (FAIL otherwise), and the
              LIF is on its home port (WARN if not: it has failed over).
  2. PORT   - the interface group under the LIF has no unexpected down ports
              (WARN). Ports known to be down (e.g. not cabled yet) can be
              listed in the config file.
  3. ONTAP  - `network ping` FROM the LIF itself, so the check uses the LIF's
              own node, port and VLAN:
                - data/management LIFs ping a probe target in their subnet
                  (the subnet's gateway by default);
                - jumbo-frame LIFs also send an 8972-byte do-not-fragment
                  ping to a host on the storage VLAN;
                - cluster LIFs ping every cluster LIF on the other node.
  4. LOCAL  - from the machine running this script: ICMP ping plus a TCP
              connect to the LIF's service ports (445 for SMB, 2049 and 111
              for NFS, 3260 for iSCSI, 22 and 443 for management). Subnets
              that are not routed to this machine (a storage VLAN, the
              cluster interconnect) are skipped here; check 3 covers them.

It also lists LACP link events (net.ifgrp.*) from the recent event log,
because a brief LACP drop makes LIFs fail over even when everything looks
fine afterwards.

Exit status is 0 if no check FAILed (warnings do not fail unless --strict).

Credentials: see `ntap-lifs --help` (secrets manager, environment or prompt).
SSH host keys are checked against ~/.ssh/known_hosts (or --known-hosts); a
cluster seen for the first time is trusted and remembered (like OpenSSH's
StrictHostKeyChecking=accept-new) unless --strict-host-key is given. A changed
key is always refused.

Per-cluster settings are optional and live in a TOML file:
--config FILE, else $NTAP_LIFS_CONFIG, else ~/.config/ontap-tools/lifs.toml
(see examples/lifs.example.toml). Without a profile the gateway of the LIF's
SVM is pinged when it is in the LIF's subnet, only link-local subnets are
skipped for local checks, and display names are shortened by dropping the
cluster name.

Usage:
  ntap-lifs <cluster>                    # full check
  ntap-lifs <cluster> --json             # machine-readable
  ntap-lifs <cluster> --no-local         # only checks from inside ONTAP
  ntap-lifs <cluster> --probe 192.0.2.0/24=192.0.2.20
  ntap-lifs <cluster> --strict           # warnings also fail
  ntap-lifs <cluster> --watch            # live dashboard, alert on changes
  ntap-lifs <cluster> --watch --interval 30 --log lifs.log --notify-cmd notify-send

In --watch mode the first pass sets a baseline (existing problems are listed
once), then only CHANGES are reported: a check that starts failing or warning
(PROBLEM / WARNING, with a terminal bell for problems), a check that recovers
(RECOVERED), any new LACP event, and losing or regaining the cluster (LOST /
RECOVERED). The SSH session is reused between passes and re-opened if it drops.

In a terminal the output is a live colour dashboard; when piped, or with
--plain, it falls back to plain timestamped lines.
"""
from __future__ import annotations

import argparse
import collections
import ipaddress
import json
import os
import platform
import shlex
import socket
import subprocess
import sys
import threading
import time
import tomllib
from dataclasses import dataclass, field

import paramiko

from .creds import (CREDENTIALS_HELP, CredentialError, Credentials, add_credential_args,
                    get_credentials, short_name)

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import (BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn,
                           TimeElapsedColumn)
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# ---------------------------------------------------------------- defaults ---
SERVICE_PORTS = {"cifs": [445], "nfs": [2049, 111], "iscsi": [3260],
                 "management": [22, 443]}
EVENT_WINDOW_MIN = 60
SEVERITY = ["SKIP", "OK", "WARN", "FAIL"]   # worst last
CLOCK = "%I:%M:%S %p"                       # times shown on screen
LINK_LOCAL = "169.254.0.0/16"               # cluster interconnect, never routed here
CONFIG_ENV = "NTAP_LIFS_CONFIG"
CONFIG_DEFAULT = os.path.join("~", ".config", "ontap-tools", "lifs.toml")
PROFILE_KEYS = {"label", "host", "secret_path", "probes", "jumbo_probes", "no_local",
                "expected_down_ports", "svm_short"}


# ---------------------------------------------------------------- profile ----
@dataclass
class Profile:
    """Per-cluster settings. Everything has a working default."""
    cluster: str                                   # lower-case short name
    label: str = ""                                # shown in titles and alerts
    host: str = ""                                 # address to connect to, if not the name
    secret_path: str = ""                          # secrets manager MOUNT/PATH, optional
    probes: dict[str, str] = field(default_factory=dict)        # CIDR -> ping target
    jumbo_probes: dict[str, str] = field(default_factory=dict)  # CIDR -> 9000-MTU host
    no_local: list[str] = field(default_factory=list)           # CIDRs not routed here
    expected_down_ports: set[str] = field(default_factory=set)  # ifgrp members known down
    svm_short: dict[str, str] = field(default_factory=dict)     # SVM -> short name

    def __post_init__(self) -> None:
        self.cluster = short_name(self.cluster)
        self.label = self.label or self.cluster.upper()
        if LINK_LOCAL not in self.no_local:
            self.no_local = [LINK_LOCAL, *self.no_local]
        for table in (self.probes, self.jumbo_probes):
            for cidr, ip in table.items():
                ipaddress.ip_network(cidr)
                ipaddress.ip_address(ip)
        for cidr in self.no_local:
            ipaddress.ip_network(cidr)

    def short_node(self, node: str) -> str:
        """'CLUSTER1-N3' -> 'N3' (drops '<cluster>-', any case)."""
        prefix = f"{self.cluster}-"
        return node[len(prefix):] if node.lower().startswith(prefix) else node

    def short_svm(self, svm: str) -> str:
        if svm in self.svm_short:
            return self.svm_short[svm]
        if svm == "Cluster":
            return "cluster"
        if svm.lower() == self.cluster:           # the admin SVM
            return "mgmt"
        return self.short_node(svm)               # '<cluster>-vm' -> 'vm'


PROFILE = Profile(cluster="cluster")   # replaced by main() for the cluster being checked


def config_path(arg: str | None) -> str:
    return os.path.expanduser(arg or os.getenv(CONFIG_ENV) or CONFIG_DEFAULT)


def load_profile(cluster: str, path: str, fallback: Profile | None = None) -> Profile:
    """[clusters.<cluster>] from the TOML file at path, else fallback, else defaults."""
    name = short_name(cluster)
    data: dict = {}
    if os.path.exists(path):
        with open(path, "rb") as f:
            data = tomllib.load(f).get("clusters", {}).get(name, {})
    if not data:
        return fallback or Profile(cluster=name)
    unknown = set(data) - PROFILE_KEYS
    if unknown:
        raise ValueError(f"{path}: unknown setting(s) for {name}: {', '.join(sorted(unknown))}")
    return Profile(cluster=name, label=data.get("label", ""), host=data.get("host", ""),
                   secret_path=data.get("secret_path", ""),
                   probes=dict(data.get("probes", {})),
                   jumbo_probes=dict(data.get("jumbo_probes", {})),
                   no_local=list(data.get("no_local", [])),
                   expected_down_ports=set(data.get("expected_down_ports", [])),
                   svm_short=dict(data.get("svm_short", {})))


# ---------------------------------------------------------------- ssh --------
KNOWN_HOSTS_DEFAULT = os.path.join("~", ".ssh", "known_hosts")


class AcceptNewPolicy(paramiko.MissingHostKeyPolicy):
    """Trust a host seen for the first time and append its key to the known_hosts
    file (OpenSSH StrictHostKeyChecking=accept-new). A host whose key CHANGED is
    never accepted: paramiko raises BadHostKeyException before this is called."""

    def __init__(self, path: str):
        self.path = path

    def missing_host_key(self, client, hostname, key) -> None:
        client.get_host_keys().add(hostname, key.get_name(), key)
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, mode=0o700, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(f"{hostname} {key.get_name()} {key.get_base64()}\n")


class Ontap:
    """Minimal ONTAP CLI over SSH. One exec channel per command."""

    def __init__(self, host: str, username: str, password: str,
                 known_hosts: str | None = None, strict_host_key: bool = False):
        self.host = host
        path = os.path.expanduser(known_hosts or KNOWN_HOSTS_DEFAULT)
        self.client = paramiko.SSHClient()
        if os.path.exists(path):
            self.client.load_host_keys(path)
        self.client.set_missing_host_key_policy(
            paramiko.RejectPolicy() if strict_host_key else AcceptNewPolicy(path))
        self.client.connect(host, username=username, password=password,
                            look_for_keys=False, allow_agent=False, timeout=15)

    def run(self, command: str, timeout: int = 60) -> str:
        _, stdout, _ = self.client.exec_command(command, timeout=timeout)
        return stdout.read().decode("utf-8", errors="replace").replace("\r", "")

    def fields(self, command: str) -> list[dict]:
        """Run a `show -fields` command and return its rows as dicts."""
        out = self.run(f'set -showseparator "|" -rows 0; {command}')
        lines = [ln.rstrip("|") for ln in out.splitlines() if "|" in ln]
        if len(lines) < 2:
            return []
        header = lines[0].split("|")
        # lines[1] repeats the header as human-readable descriptions
        return [dict(zip(header, ln.split("|"))) for ln in lines[2:]]

    def ping(self, vserver: str, lif: str, dest: str, jumbo: bool = False) -> bool:
        cmd = f"network ping -vserver {vserver} -lif {lif} -destination {dest} -count 3"
        if jumbo:
            cmd += " -packet-size 8972 -disallow-fragmentation true"
        return "is alive" in self.run(cmd)

    def close(self) -> None:
        self.client.close()


# ---------------------------------------------------------------- local ------
def ping_command(target: str, system: str | None = None) -> list[str]:
    """Three pings with a one-second reply timeout, in the local ping's dialect."""
    system = system or platform.system()
    if system == "Windows":
        return ["ping", "-n", "3", "-w", "1000", target]
    if system == "Darwin":                           # -W is in milliseconds on macOS
        return ["ping", "-c", "3", "-W", "1000", target]
    return ["ping", "-c", "3", "-W", "1", target]


def local_ping(target: str) -> bool:
    try:
        r = subprocess.run(ping_command(target), capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def tcp_open(target: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((target, port), timeout=timeout):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------- checks -----
def subnet_of(lif: dict) -> Network:
    return ipaddress.ip_network(f"{lif['address']}/{lif['netmask-length']}", strict=False)


def lookup(table: dict[str, str], net: Network) -> str | None:
    for cidr, ip in table.items():
        if ipaddress.ip_network(cidr) == net:
            return ip
    return None


def services_for(lif: dict) -> list[str]:
    if lif["service-policy"] == "default-management":
        return ["management"]
    return [p for p in lif["data-protocol"].split(",") if p in SERVICE_PORTS]


def check_lif(ontap: Ontap, lif: dict, ctx: dict) -> dict:
    res = {"vserver": lif["vserver"], "lif": lif["lif"], "address": lif["address"],
           "node": lif["curr-node"], "port": lif["curr-port"],
           "home": f"{lif['home-node']}:{lif['home-port']}", "checks": []}

    def add(name: str, level: str, detail: str) -> None:
        res["checks"].append({"check": name, "result": level, "detail": detail})

    # 1. state
    up = lif["status-admin"] == "up" and lif["status-oper"] == "up"
    add("state", "OK" if up else "FAIL",
        f"admin {lif['status-admin']}, oper {lif['status-oper']}")
    if lif["is-home"] == "true":
        add("home", "OK", "on home port")
    else:
        add("home", "WARN", f"NOT home: running on {lif['curr-node']}:{lif['curr-port']}, "
                            f"home is {lif['home-node']}:{lif['home-port']}")

    # 2. interface group under a VLAN port such as a0a-100
    base = lif["curr-port"].split("-")[0]
    ifgrp = ctx["ifgrps"].get((lif["curr-node"], base))
    if ifgrp is not None:
        down = {p for p in ifgrp["down-ports"].split(",") if p and p != "-"}
        unexpected = down - ctx["expected_down"]
        if unexpected:
            add("ifgrp", "WARN", f"{base} on {lif['curr-node']} has ports down: "
                                 f"{','.join(sorted(unexpected))}")
        else:
            add("ifgrp", "OK", f"{base} up ports {ifgrp['up-ports']}")

    if not up:
        return res
    net = subnet_of(lif)

    # 3. ping from inside ONTAP, sourced from this LIF
    if lif["vserver"] == "Cluster":
        peers = [c["address"] for c in ctx["lifs"]
                 if c["vserver"] == "Cluster" and c["curr-node"] != lif["curr-node"]]
        for peer in peers:
            ok = ontap.ping("Cluster", lif["lif"], peer)
            add("ontap-ping", "OK" if ok else "FAIL", f"-> {peer} (cluster peer)")
    else:
        gw = ctx["gateways"].get(lif["vserver"])
        target = lookup(ctx["probes"], net)
        if target is None and gw and ipaddress.ip_address(gw) in net:
            target = gw
        if target:
            ok = ontap.ping(lif["vserver"], lif["lif"], target)
            add("ontap-ping", "OK" if ok else "FAIL", f"-> {target}")
        else:
            add("ontap-ping", "WARN", f"no probe target for {net}; use --probe")
        jumbo_target = lookup(ctx["jumbo_probes"], net)
        if jumbo_target and ctx["port_mtu"].get((lif["curr-node"], lif["curr-port"])) == "9000":
            ok = ontap.ping(lif["vserver"], lif["lif"], jumbo_target, jumbo=True)
            add("ontap-jumbo", "OK" if ok else "FAIL", f"-> {jumbo_target} 8972 bytes DF")

    # 4. from this machine
    if ctx["no_local"] or any(net.subnet_of(n) for n in ctx["no_local_nets"]):
        add("local", "SKIP", "subnet not routed to this machine")
        return res
    add("local-ping", "OK" if local_ping(lif["address"]) else "FAIL", "ICMP from here")
    for svc in services_for(lif):
        for port in SERVICE_PORTS[svc]:
            ok = tcp_open(lif["address"], port)
            add("local-tcp", "OK" if ok else "FAIL", f"{svc} tcp/{port}")
    return res


def worst_of(r: dict) -> str:
    return max((c["result"] for c in r["checks"]), key=SEVERITY.index)


def parse_map(items: list[str], base: dict[str, str]) -> dict[str, str]:
    out = dict(base)
    for item in items:
        cidr, _, ip = item.partition("=")
        ipaddress.ip_network(cidr)
        ipaddress.ip_address(ip)
        out[cidr] = ip
    return out


def run_checks(ontap: Ontap, args: argparse.Namespace,
               progress=None) -> tuple[list[dict], list[dict]]:
    """One full pass: every LIF checked, plus recent LACP events.

    progress(done, total, label) is called before each LIF is checked.
    """
    lifs = ontap.fields("network interface show -fields address,netmask-length,"
                        "service-policy,data-protocol,status-admin,status-oper,"
                        "home-node,home-port,curr-node,curr-port,is-home")
    if not lifs:
        raise RuntimeError("no LIFs returned; check the readonly login")
    routes = ontap.fields("network route show -fields destination,gateway")
    ifgrps = ontap.fields("network port ifgrp show -fields up-ports,down-ports")
    ports = ontap.fields("network port show -fields mtu")
    events = ontap.fields(f"event log show -time >{args.events}m -event net.ifgrp* "
                          "-fields time,node,event")
    ctx = {
        "lifs": lifs,
        "gateways": {r["vserver"]: r["gateway"] for r in routes
                     if r["destination"] == "0.0.0.0/0"},
        "ifgrps": {(g["node"], g["ifgrp"]): g for g in ifgrps},
        "port_mtu": {(p["node"], p["port"]): p["mtu"] for p in ports},
        "probes": parse_map(args.probe, PROFILE.probes),
        "jumbo_probes": parse_map(args.jumbo_probe, PROFILE.jumbo_probes),
        "no_local": args.no_local,
        "no_local_nets": [ipaddress.ip_network(n) for n in PROFILE.no_local],
        "expected_down": PROFILE.expected_down_ports,
    }
    results = []
    for i, lif in enumerate(lifs):
        if progress:
            progress(i, len(lifs), f"{lif['vserver']}/{lif['lif']}")
        results.append(check_lif(ontap, lif, ctx))
    if progress:
        progress(len(lifs), len(lifs), "done")
    return results, events


def clean_event(e: dict) -> tuple[str, str, str]:
    return (e.get("time", "?").strip('"'), e.get("node", "?"),
            e.get("event", "").strip('"'))


# ---------------------------------------------------------------- plain out --
def print_report(results: list[dict], events: list[dict], window: int) -> None:
    for r in results:
        worst = worst_of(r)
        print(f"[{worst:4}] {r['vserver']}/{r['lif']}  {r['address']}  "
              f"on {r['node']}:{r['port']}")
        if worst in ("WARN", "FAIL"):
            for c in r["checks"]:
                print(f"         {c['result']:4}  {c['check']:<11} {c['detail']}")
    print()
    if events:
        print(f"LACP events in the last {window} min:")
        for e in events:
            t, node, text = clean_event(e)
            print(f"  {t}  {node}  {text[:110]}")
        print()
    counts = summary_counts(results)
    print(f"SUMMARY: {len(results)} LIFs - {counts['OK']} OK, {counts['WARN']} warning, "
          f"{counts['FAIL']} failed")


def summary_counts(results: list[dict]) -> dict[str, int]:
    counts = {"OK": 0, "WARN": 0, "FAIL": 0}
    for r in results:
        w = worst_of(r)
        counts["OK" if w == "SKIP" else w] += 1
    return counts


# ---------------------------------------------------------------- rich out ---
# Dashboard columns: (header, checks that roll up into it)
COLUMNS = [("State", ("state",)), ("Home", ("home",)), ("IfGrp", ("ifgrp",)),
           ("Ping", ("ontap-ping",)), ("Jumbo", ("ontap-jumbo",)),
           ("Local", ("local", "local-ping", "local-tcp"))]
CELL = {"OK": ("✔", "bold green"), "WARN": ("▲", "bold yellow"),
        "FAIL": ("✖", "bold red blink"), "SKIP": ("·", "grey50")}
BADGE = {"OK": (" ● OK   ", "bold black on green"),
         "WARN": (" ▲ WARN ", "bold black on yellow"),
         "FAIL": (" ✖ FAIL ", "bold white on red blink")}
LEVEL_STYLE = {"PROBLEM": "bold white on red", "LOST": "bold white on red",
               "WARNING": "bold black on yellow", "RECOVERED": "bold black on green",
               "INFO": "bold white on blue"}


def short_node(node: str) -> str:
    return PROFILE.short_node(node)


def short_lif(r: dict) -> str:
    """'<cluster>-vm/lif_n1_<cluster>-vm_NAS' -> 'vm  lif_n1_NAS' to keep the table narrow."""
    vs = PROFILE.short_svm(r["vserver"])
    lif = r["lif"].replace(f"_{r['vserver']}", "")
    return f"{vs:<7} {PROFILE.short_node(lif)}"


def results_table(results: list[dict], since: dict | None = None) -> "Table":
    t = Table(box=box.ROUNDED, expand=True, header_style="bold cyan",
              border_style="bright_black", row_styles=["", "on grey11"])
    t.add_column("Status", justify="center", no_wrap=True, min_width=8)
    t.add_column("LIF", style="bold", no_wrap=True, overflow="ellipsis", ratio=1)
    t.add_column("Address", style="cyan", no_wrap=True, min_width=14)
    t.add_column("Where", no_wrap=True, min_width=10)
    for header, _ in COLUMNS:
        t.add_column(header, justify="center", no_wrap=True, min_width=len(header))
    if since is not None:
        t.add_column("Since", justify="right", style="grey62", no_wrap=True, min_width=11)
    for r in results:
        worst = worst_of(r)
        label, style = BADGE["OK" if worst == "SKIP" else worst]
        where = Text(f"{short_node(r['node'])}:{r['port']}")
        home_node, home_port = r["home"].split(":")
        if (home_node, home_port) != (r["node"], r["port"]):
            where.append(f"  ⇄ home {short_node(home_node)}", style="yellow")
        cells = []
        for _, checks in COLUMNS:
            levels = [c["result"] for c in r["checks"] if c["check"] in checks]
            if not levels:
                cells.append(Text("–", style="grey35"))
                continue
            sym, sty = CELL[max(levels, key=SEVERITY.index)]
            cells.append(Text(sym, style=sty))
        row = [Text(label, style=style), Text(short_lif(r)), r["address"], where, *cells]
        if since is not None:
            row.append(since.get((r["vserver"], r["lif"]), ""))
        t.add_row(*row)
    return t


def problem_lines(results: list[dict]) -> list["Text"]:
    lines = []
    for r in results:
        for c in r["checks"]:
            if c["result"] in ("WARN", "FAIL"):
                sym, sty = CELL[c["result"]]
                line = Text(f" {sym} ", style=sty)
                line.append(f"{r['vserver']}/{r['lif']} ", style="bold")
                line.append(f"{c['check']}: {c['detail']}")
                lines.append(line)
    return lines


def summary_text(results: list[dict], events: list[dict]) -> "Text":
    c = summary_counts(results)
    t = Text()
    t.append(f" ✔ {c['OK']} OK ", style="bold black on green")
    t.append("  ")
    t.append(f" ▲ {c['WARN']} WARN ", style="bold black on yellow" if c["WARN"] else "grey50")
    t.append("  ")
    t.append(f" ✖ {c['FAIL']} FAIL ", style="bold white on red" if c["FAIL"] else "grey50")
    t.append(f"   {len(results)} LIFs", style="grey62")
    if events:
        t.append(f"   ⚡ {len(events)} LACP event(s) recently", style="bold yellow")
    return t


def open_ontap(args: argparse.Namespace, creds: Credentials, host: str) -> Ontap:
    return Ontap(host, creds.username, creds.password, args.known_hosts, args.strict_host_key)


def rich_one_shot(args: argparse.Namespace, console: "Console", creds: Credentials,
                  host: str) -> tuple[list, list]:
    with Progress(SpinnerColumn("dots12", style="cyan"),
                  TextColumn("[bold cyan]{task.description}"),
                  BarColumn(bar_width=None, complete_style="green", pulse_style="cyan"),
                  MofNCompleteColumn(), TimeElapsedColumn(),
                  console=console, transient=True) as prog:
        task = prog.add_task(f"connecting to {host}", total=None)
        ontap = open_ontap(args, creds, host)
        try:
            def on_progress(done, total, label):
                prog.update(task, total=total, completed=done, description=f"checking {label}")
            results, events = run_checks(ontap, args, on_progress)
        finally:
            ontap.close()

    console.print(report_view(results, events, host, args.events))
    return results, events


def report_view(results: list[dict], events: list[dict], host: str, window: int) -> Group:
    """The one-shot report: LIF table, problems, recent LACP events and the summary."""
    parts: list = [Panel(results_table(results), title=f"[bold]⚡ {PROFILE.label} LIF check",
                         subtitle=f"[grey62]{host}  {time.strftime(CLOCK)}",
                         border_style="cyan", box=box.HEAVY)]
    problems = problem_lines(results)
    if problems:
        parts.append(Panel(Group(*problems), title="[bold yellow]Problems",
                           border_style="yellow", box=box.ROUNDED))
    if events:
        ev = Table.grid(padding=(0, 2))
        for e in events:
            t, node, text = clean_event(e)
            ev.add_row(Text(t, style="grey62"), Text(short_node(node), style="bold"),
                       Text(text[:100], style="yellow"))
        parts.append(Panel(ev, title=f"[bold yellow]⚡ LACP events, last {window} min",
                           border_style="yellow", box=box.ROUNDED))
    parts.append(summary_text(results, events))
    return Group(*parts)


# ---------------------------------------------------------------- watch ------
# Checks whose detail names the target (several per LIF); the others are one per LIF
# and their detail text changes with the state, so it is not part of the key.
MULTI_CHECKS = {"ontap-ping", "ontap-jumbo", "local-tcp"}


def check_states(results: list[dict]) -> dict[tuple, tuple[str, str]]:
    """Map (vserver, lif, check, target) -> (result, detail) for comparison between passes."""
    states = {}
    for r in results:
        for c in r["checks"]:
            target = c["detail"] if c["check"] in MULTI_CHECKS else ""
            states[(r["vserver"], r["lif"], c["check"], target)] = (c["result"], c["detail"])
    return states


def event_key(e: dict) -> tuple:
    return (e.get("time", ""), e.get("node", ""), e.get("event", ""))


def describe(key: tuple, detail: str) -> str:
    vserver, lif, check, _ = key
    return f"{vserver}/{lif}  {check}: {detail}"


class PlainUI:
    """Timestamped lines, for pipes, log files and --plain."""

    def __init__(self, alerter: "Alerter"):
        self.alerter = alerter

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def alert(self, level: str, message: str) -> None:
        line = self.alerter.record(level, message)
        print(("\a" if level in ("PROBLEM", "LOST") else "") + line, flush=True)

    def progress(self, done: int, total: int, label: str) -> None:
        pass

    def pass_started(self, n: int) -> None:
        pass

    def pass_done(self, results: list[dict], events: list[dict], since: dict) -> None:
        pass

    def connection(self, ok: bool, error: str = "") -> None:
        pass

    def waiting(self, remaining: float, interval: int) -> None:
        pass


class RichUI:
    """Live dashboard: table redrawn in place, alerts scroll above it."""

    def __init__(self, alerter: "Alerter", host: str, interval: int, console: "Console"):
        self.alerter = alerter
        self.host = host
        self.interval = interval
        self.console = console
        self.lock = threading.Lock()
        self.results: list[dict] = []
        self.events: list[dict] = []
        self.since: dict = {}
        self.pass_no = 0
        self.checking = True
        self.done, self.total, self.label = 0, 0, "connecting"
        self.remaining = 0.0
        self.last_pass = "never"
        self.conn_ok = True
        self.conn_error = ""
        self.started = time.time()
        self.recent = collections.deque(maxlen=6)
        self.spinner = Spinner("dots12", style="bold cyan")
        self.live = Live(self, console=console, refresh_per_second=10, transient=False)

    def __enter__(self):
        self.live.__enter__()
        return self

    def __exit__(self, *exc):
        return self.live.__exit__(*exc)

    # -- events from the monitor loop
    def alert(self, level: str, message: str) -> None:
        line = self.alerter.record(level, message)
        text = Text(f"{time.strftime(CLOCK)} ", style="grey62")
        text.append(f" {level} ", style=LEVEL_STYLE.get(level, "bold"))
        text.append(f" {message}")
        if level in ("PROBLEM", "LOST"):
            self.console.file.write("\a")
        self.live.console.print(text)
        with self.lock:
            self.recent.appendleft(text)

    def progress(self, done: int, total: int, label: str) -> None:
        with self.lock:
            self.done, self.total, self.label = done, total, label

    def pass_started(self, n: int) -> None:
        with self.lock:
            self.pass_no, self.checking = n, True
            self.done, self.total, self.label = 0, 0, "reading cluster state"

    def pass_done(self, results: list[dict], events: list[dict], since: dict) -> None:
        with self.lock:
            self.results, self.events, self.since = results, events, dict(since)
            self.checking = False
            self.last_pass = time.strftime(CLOCK)

    def connection(self, ok: bool, error: str = "") -> None:
        with self.lock:
            self.conn_ok, self.conn_error = ok, error
            if not ok:
                self.checking = False

    def waiting(self, remaining: float, interval: int) -> None:
        with self.lock:
            self.remaining = remaining

    # -- rendering, called by Live several times a second
    def _header(self) -> "Text":
        beat = "♥" if int(time.time() * 2) % 2 else "♡"
        t = Text()
        t.append(f" {beat} ", style="bold red" if self.conn_ok else "bold grey50")
        t.append(f"{PROFILE.label} LIF monitor", style="bold white")
        t.append(f"   {self.host}", style="cyan")
        t.append(f"   pass #{self.pass_no}", style="grey62")
        t.append(f"   last {self.last_pass}", style="grey62")
        up = int(time.time() - self.started)
        t.append(f"   up {up // 3600:02d}:{up % 3600 // 60:02d}:{up % 60:02d}", style="grey62")
        return t

    def _status_line(self):
        if not self.conn_ok:
            blink = Text(" ✖ CLUSTER UNREACHABLE ", style="bold white on red blink")
            blink.append(f"  {self.conn_error[:90]}  retrying in {int(self.remaining)}s",
                         style="red")
            return blink
        if self.checking:
            grid = Table.grid(padding=(0, 1))
            grid.add_column()
            grid.add_column()
            frac = (self.done / self.total) if self.total else 0
            width = 30
            filled = int(frac * width)
            bar = Text("━" * filled, style="bold cyan")
            bar.append("━" * (width - filled), style="grey23")
            label = Text(f" checking {self.label} ", style="bold cyan")
            label.append(f"{self.done}/{self.total or '?'} ", style="grey62")
            label.append_text(bar)
            grid.add_row(self.spinner, label)
            return grid
        width = 30
        frac = 1 - (self.remaining / self.interval) if self.interval else 1
        filled = int(max(0.0, min(1.0, frac)) * width)
        bar = Text("▰" * filled, style="bold green")
        bar.append("▱" * (width - filled), style="grey35")
        t = Text(" ⏱ next pass in ", style="grey62")
        t.append(f"{int(self.remaining):>3}s ", style="bold white")
        t.append_text(bar)
        return t

    def __rich__(self):
        with self.lock:
            parts: list = [self._header(), Text()]
            if self.results:
                parts.append(results_table(self.results, self.since))
                parts.append(summary_text(self.results, self.events))
            parts.append(Text())
            parts.append(self._status_line())
            if self.recent:
                parts.append(Text())
                parts.append(Text(" recent alerts", style="bold grey62"))
                parts.extend(self.recent)
            border = "red" if (not self.conn_ok or any(
                worst_of(r) == "FAIL" for r in self.results)) else "cyan"
            return Panel(Group(*parts), box=box.HEAVY, border_style=border,
                         title=f"[bold]⚡ {PROFILE.label} network watch", subtitle="[grey50]Ctrl-C to stop")


class Alerter:
    """Formats alert lines, appends them to --log and runs --notify-cmd."""

    def __init__(self, notify_cmd: str | None, log_path: str | None):
        self.notify_cmd = notify_cmd
        self.log_path = log_path

    def record(self, level: str, message: str) -> str:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {level:<9} {message}"
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        if self.notify_cmd and level in ("PROBLEM", "LOST", "RECOVERED"):
            try:
                subprocess.run([*shlex.split(self.notify_cmd), f"{PROFILE.label} {level}: {message}"],
                               timeout=30, check=False, capture_output=True)
            except (OSError, subprocess.TimeoutExpired):
                pass
        return line


def watch(args: argparse.Namespace, use_rich: bool, creds: Credentials, host: str) -> int:
    alerter = Alerter(args.notify_cmd, args.log)
    if use_rich:
        ui = RichUI(alerter, host, args.interval, Console())
    else:
        ui = PlainUI(alerter)
    ontap: Ontap | None = None
    prev: dict[tuple, tuple[str, str]] | None = None
    seen_events: set[tuple] = set()
    lif_level: dict[tuple, str] = {}
    since: dict[tuple, str] = {}
    lost = False
    pass_no = 0
    with ui:
        ui.alert("INFO", f"watching {host} every {args.interval}s (Ctrl-C to stop)")
        try:
            while True:
                started = time.monotonic()
                pass_no += 1
                ui.pass_started(pass_no)
                try:
                    if ontap is None:
                        ontap = open_ontap(args, creds, host)
                    results, events = run_checks(ontap, args, ui.progress)
                except Exception as err:  # SSH drop, cluster mgmt down, parse failure
                    if ontap is not None:
                        ontap.close()
                        ontap = None
                    ui.connection(False, str(err))
                    if not lost:
                        ui.alert("LOST", f"cannot check the cluster: {err}")
                        lost = True
                else:
                    ui.connection(True)
                    if lost:
                        ui.alert("RECOVERED", "cluster reachable again")
                        lost = False
                    now = time.strftime(CLOCK)
                    for r in results:
                        key, level = (r["vserver"], r["lif"]), worst_of(r)
                        if lif_level.get(key) != level:
                            lif_level[key], since[key] = level, now
                    states = check_states(results)
                    if prev is None:
                        problems = {k: v for k, v in states.items() if v[0] in ("WARN", "FAIL")}
                        for key, (level, detail) in sorted(problems.items()):
                            ui.alert("PROBLEM" if level == "FAIL" else "WARNING",
                                     f"(already present) {describe(key, detail)}")
                        ui.alert("INFO", f"baseline: {len(results)} LIFs, "
                                         f"{len(problems)} open issue(s)")
                        seen_events = {event_key(e) for e in events}
                    else:
                        for key in sorted(set(prev) | set(states)):
                            old = prev.get(key, ("MISSING", ""))
                            new = states.get(key, ("MISSING", "check no longer runs"))
                            if old[0] == new[0]:
                                continue
                            if new[0] in ("FAIL", "MISSING"):
                                ui.alert("PROBLEM", describe(key, new[1]))
                            elif new[0] == "WARN":
                                ui.alert("WARNING", describe(key, new[1]))
                            elif old[0] in ("WARN", "FAIL") and new[0] == "OK":
                                ui.alert("RECOVERED", describe(key, new[1]))
                        for e in events:
                            if event_key(e) not in seen_events:
                                seen_events.add(event_key(e))
                                _, node, text = clean_event(e)
                                ui.alert("PROBLEM", f"LACP event on {node}: {text[:110]}")
                    prev = states
                    ui.pass_done(results, events, since)
                deadline = started + args.interval
                while (left := deadline - time.monotonic()) > 0:
                    ui.waiting(left, args.interval)
                    time.sleep(min(0.2, left))
        except KeyboardInterrupt:
            ui.alert("INFO", "stopped")
            return 0
        finally:
            if ontap is not None:
                ontap.close()


# ---------------------------------------------------------------- main -------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ntap-lifs",
        description="Check reachability of every LIF on a NetApp ONTAP cluster (read-only).",
        epilog=CREDENTIALS_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cluster", help="cluster management address: DNS name or IP; its short "
                                    "name picks the [clusters.<name>] config section")
    ap.add_argument("--config", metavar="FILE",
                    help=f"per-cluster settings (default ${CONFIG_ENV}, else {CONFIG_DEFAULT})")
    ap.add_argument("--probe", action="append", default=[], metavar="CIDR=IP",
                    help="ping target for LIFs in CIDR (default: the subnet's gateway)")
    ap.add_argument("--jumbo-probe", action="append", default=[], metavar="CIDR=IP",
                    help="host for the 8972-byte ping from 9000-MTU LIFs in CIDR")
    ap.add_argument("--no-local", action="store_true",
                    help="skip ping/TCP checks from this machine")
    ap.add_argument("--events", type=int, default=EVENT_WINDOW_MIN, metavar="MIN",
                    help=f"show LACP events from the last MIN minutes (default {EVENT_WINDOW_MIN})")
    ap.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--plain", action="store_true",
                    help="plain text output even in a terminal (no colours or animation)")
    ap.add_argument("--watch", action="store_true",
                    help="run continuously and alert when anything changes")
    ap.add_argument("--interval", type=int, default=60, metavar="SEC",
                    help="seconds between passes in --watch mode (default 60)")
    ap.add_argument("--notify-cmd", metavar="CMD",
                    help="in --watch mode, run CMD with the alert text as last argument "
                         "(e.g. 'notify-send' or a mail script)")
    ap.add_argument("--log", metavar="FILE", help="in --watch mode, also append alerts to FILE")
    ssh = ap.add_argument_group("SSH host key")
    ssh.add_argument("--known-hosts", metavar="FILE",
                     help=f"known_hosts file to check and record keys in "
                          f"(default {KNOWN_HOSTS_DEFAULT})")
    ssh.add_argument("--strict-host-key", action="store_true",
                     help="refuse a cluster whose key is not in the known_hosts file yet "
                          "(default: trust and remember it on first use)")
    add_credential_args(ap)
    return ap


def main(argv: list[str] | None = None, fallback: Profile | None = None) -> int:
    """Run the checker. argv defaults to sys.argv[1:]. fallback is the profile used for
    the cluster when the config file has no [clusters.<name>] section (wrappers pass it)."""
    ap = build_parser()
    args = ap.parse_args(argv)

    global PROFILE
    try:
        PROFILE = load_profile(args.cluster, config_path(args.config), fallback)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as err:
        ap.error(str(err))

    try:
        creds = get_credentials(args.cluster, args.secret_path, args.user,
                                default_secret_path=PROFILE.secret_path or None)
    except CredentialError as err:
        print(f"ntap-lifs: {err}", file=sys.stderr)
        return 2
    host = creds.host or PROFILE.host or args.cluster

    use_rich = not args.plain and not args.json and sys.stdout.isatty()

    if args.watch:
        return watch(args, use_rich, creds, host)

    try:
        if use_rich:
            results, events = rich_one_shot(args, Console(), creds, host)
        else:
            ontap = open_ontap(args, creds, host)
            try:
                results, events = run_checks(ontap, args)
            finally:
                ontap.close()
            if args.json:
                print(json.dumps({"lifs": results, "lacp_events": events}, indent=2))
            else:
                print_report(results, events, args.events)
    except (paramiko.SSHException, OSError) as err:
        print(f"ntap-lifs: cannot check {host}: {err}", file=sys.stderr)
        return 2

    levels = {c["result"] for r in results for c in r["checks"]}
    if "FAIL" in levels or (args.strict and "WARN" in levels):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
