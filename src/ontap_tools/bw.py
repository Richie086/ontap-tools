"""
ntap-bw - live throughput of an ONTAP cluster's network ports and of its
SnapMirror transfers, over the REST API. Strictly read-only. Full
documentation: ntap-bw --help
"""
from __future__ import annotations

import argparse
import sys
import time
from collections import deque
from datetime import datetime

import requests
import urllib3
from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .creds import CREDENTIALS_HELP, CredentialError, add_credential_args, get_credentials, short_name

PORT_FIELDS = ("name,node.name,type,state,speed,broadcast_domain.ipspace.name,"
               "statistics.throughput_raw.read,statistics.throughput_raw.write,"
               "statistics.timestamp")
MIRROR_FIELDS = ("uuid,source.path,destination.path,state,healthy,"
                 "transfer.state,transfer.bytes_transferred")

console = Console(highlight=False)

ABOUT = """\
WHAT IT SHOWS
  Every few seconds, two tables:
    PORTS      read and write rate of each network port on every node, in
               MB/s and Mbit/s, with the highest rate seen since the start.
               "read" and "write" are ONTAP's own names for the two directions
               of the port counters. Without --ports: every port that is up,
               except those in the Cluster IPspace (see --include-cluster).
    MIRRORS    for each SnapMirror relationship the cluster is the destination
               of: state, health, and while a transfer runs, how many bytes it
               has moved and its rate (from the change in bytes between polls).
  The display is colour-coded: a bar per direction shows the rate against the
  port's link speed (green under 50%, yellow under 80%, red above), a sparkline
  shows the last readings, and each mirror has a status glyph. Set NO_COLOR=1
  for plain text. Ports with no link speed (VLANs) are scaled to the busiest
  rate seen so far.
  Rates come from the change in ONTAP's byte counters divided by the time
  between the two counter readings, so they stay right if a poll is late.

  Nothing is changed: the tool only sends GET requests. Stop it with Ctrl-C;
  it then prints the average and peak rates for the run.

  Run it against the DESTINATION cluster to see the mirror transfer rate, and
  against the source (or the same port names there) to compare both ends.
  Needs ONTAP 9.8 or later (port throughput counters in the REST API).

TLS
  The cluster's HTTPS certificate is checked against the system CA store, or
  --ca-bundle FILE (or REQUESTS_CA_BUNDLE). --insecure skips the check; use it
  only on a network you trust.
"""

EXAMPLES = """\
EXAMPLES
  Watch every port that is up on cluster1, every 5 seconds:
    ntap-bw cluster1.example.com

  Faster refresh, two ports only:
    ntap-bw cluster1.example.com --ports a0a,a0a-100 --interval 2

  Take 12 readings and stop (for a log or a quick check):
    ntap-bw cluster1.example.com --count 12

  Credentials from the secrets manager, one secret per cluster:
    export ONTAP_SECRET_PATH='secret/ontap/{cluster}-readonly'
    ntap-bw cluster1.example.com
"""


class Abort(Exception):
    """A request failed; the message says why."""


def bad(msg: str) -> None:
    console.print(f"  [bold red]✘[/] {msg}")


def error_text(r: requests.Response) -> str:
    try:
        e = r.json().get("error", {})
        return f"HTTP {r.status_code}: {e.get('message', r.text)} (code {e.get('code', '?')})"
    except ValueError:
        return f"HTTP {r.status_code}: {r.text[:200]}"


class Rest:
    """Read-only ONTAP REST client: GET only."""

    def __init__(self, host: str, user: str, password: str, verify: bool | str = True):
        self.base = f"https://{host}/api"
        self.user = user
        self.s = requests.Session()
        self.s.auth = (user, password)
        self.s.verify = verify
        self.s.headers["Accept"] = "application/json"

    def get(self, path: str, params: dict, tries: int = 3) -> requests.Response:
        """GET that survives ONTAP closing an idle keep-alive connection: a dropped
        connection is retried (the session reconnects by itself), anything else is raised."""
        for attempt in range(tries):
            try:
                return self.s.get(self.base + path, params=params, timeout=60)
            except requests.ConnectionError:
                if attempt == tries - 1:
                    raise
                time.sleep(1)
        raise AssertionError("unreachable")


def rate(prev: float, cur: float, t_prev: float, t_cur: float) -> float | None:
    """Bytes per second between two counter readings; None if it cannot be trusted
    (no time passed, or the counter went backwards after a reset)."""
    dt = t_cur - t_prev
    if dt <= 0 or cur < prev:
        return None
    return (cur - prev) / dt


def fmt(bps: float | None) -> str:
    if bps is None:
        return "-"
    return f"{bps / 1e6:8.1f} MB/s {bps * 8 / 1e6:9.1f} Mbit/s"


def parse_ts(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


UNICODE = (console.encoding or "").lower().startswith("utf")
SPARK = "▁▂▃▄▅▆▇█" if UNICODE else "_.-=#"
SPARK_LEN = 16
BAR_WIDTH = 14
BAR_FULL, BAR_EMPTY = ("█", "░") if UNICODE else ("#", "-")
PARTIAL = "▏▎▍▌▋▊▉" if UNICODE else ""
G_DOWN, G_UP = ("▼", "▲") if UNICODE else ("v", "^")
G_OK, G_BAD, G_BUSY, G_IDLE = ("●", "✖", "⇅", "○") if UNICODE else ("o", "x", "~", ".")
SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if UNICODE else "|/-\\"
FLOOR_BPS = 12.5e6          # 100 Mbit/s: keeps idle noise from filling a bar
BOX = box.ROUNDED if UNICODE else box.ASCII


class Meter:
    """Remembers the last reading of one counter and the rate statistics."""

    def __init__(self) -> None:
        self.last: tuple[float, float] | None = None
        self.peak = 0.0
        self.total_bytes = 0.0
        self.total_time = 0.0
        self.history: deque[float] = deque(maxlen=SPARK_LEN)

    def update(self, value: float, when: float) -> float | None:
        r = None
        if self.last is not None:
            r = rate(self.last[0], value, self.last[1], when)
            if r is not None:
                self.peak = max(self.peak, r)
                self.total_bytes += value - self.last[0]
                self.total_time += when - self.last[1]
                self.history.append(r)
        self.last = (value, when)
        return r

    @property
    def average(self) -> float | None:
        return self.total_bytes / self.total_time if self.total_time > 0 else None


def has_counters(port: dict) -> bool:
    stats = port.get("statistics") or {}
    raw = stats.get("throughput_raw") or {}
    return "read" in raw and "write" in raw and bool(stats.get("timestamp"))


def select_ports(records: list[dict], explicit: bool, include_cluster: bool) -> list[dict]:
    """Ports with throughput counters; without an explicit list, skip the Cluster IPspace."""
    out = []
    for p in records:
        if not has_counters(p):
            continue
        ipspace = ((p.get("broadcast_domain") or {}).get("ipspace") or {}).get("name")
        if not explicit and not include_cluster and ipspace == "Cluster":
            continue
        out.append(p)
    return out


def read_ports(rest: Rest, ports: str | None, include_cluster: bool = False) -> list[dict]:
    params = {"fields": PORT_FIELDS, "order_by": "node.name,name"}
    if ports:
        params["name"] = "|".join(p.strip() for p in ports.split(",") if p.strip())
    else:
        params["state"] = "up"
    r = rest.get("/network/ethernet/ports", params)
    if not r.ok:
        raise Abort(f"reading ports: {error_text(r)}")
    return select_ports(r.json().get("records", []), bool(ports), include_cluster)


def read_mirrors(rest: Rest) -> list[dict]:
    r = rest.get("/snapmirror/relationships", {"fields": MIRROR_FIELDS})
    if not r.ok:
        raise Abort(f"reading SnapMirror relationships: {error_text(r)}")
    return r.json().get("records", [])


def util_style(frac: float) -> str:
    return "green" if frac < 0.5 else "yellow" if frac < 0.8 else "bold red"


def bar(bps: float | None, scale: float) -> Text:
    """A fixed-width usage bar coloured by how full it is."""
    frac = 0.0 if not bps or scale <= 0 else min(1.0, bps / scale)
    cells = frac * BAR_WIDTH
    full = int(cells)
    part = PARTIAL[int((cells - full) * len(PARTIAL))] if PARTIAL and full < BAR_WIDTH and cells > full else ""
    t = Text()
    t.append(BAR_FULL * full + part, style=util_style(frac))
    t.append(BAR_EMPTY * (BAR_WIDTH - full - len(part)), style="grey37")
    return t


def sparkline(values) -> Text:
    vals = list(values)
    if not vals:
        return Text("-", style="dim")
    top = max(vals) or 1.0
    chars = "".join(SPARK[min(len(SPARK) - 1, int(v / top * (len(SPARK) - 1) + 0.5))] for v in vals)
    return Text(chars.ljust(SPARK_LEN), style="cyan")


def rate_cell(bps: float | None, scale: float, glyph: str, colour: str,
              wide: bool = True) -> Text:
    t = Text(f"{glyph} ", style=colour)
    t.append_text(bar(bps, scale))
    if bps is None:
        t.append("  waiting...", style="dim")
    else:
        t.append(f" {bps / 1e6:7.1f} MB/s", style="bold")
        if wide:
            t.append(f" {bps * 8 / 1e6:8.1f} Mbit/s", style="dim")
    return t


def port_scale(port: dict, *meters: Meter) -> float:
    """Bytes per second that fills the bar: the link speed when ONTAP reports it,
    otherwise the busiest rate seen so far (never below FLOOR_BPS)."""
    if port.get("speed"):
        return port["speed"] * 1e6 / 8
    return max([FLOOR_BPS] + [m.peak for m in meters])


STATE_STYLE = {"snapmirrored": "green", "uninitialized": "yellow", "paused": "yellow",
               "broken-off": "red", "broken_off": "red"}


def build_view(ports: list[dict], port_meters: dict, mirrors: list[dict],
               mirror_meters: dict, started: float, target: str = "", n: int = 0,
               interval: float = 5.0) -> Group:
    now = time.time()
    wide = console.width >= 150          # Mbit/s next to MB/s needs the room
    peaks = console.width >= 100         # and so does the peak column
    head = Text()
    head.append(f"{SPIN[n % len(SPIN)]} ", style="bold cyan")
    head.append(target.upper() or "ONTAP", style="bold white")
    head.append(f"   reading {n}   running {now - started:.0f}s   every {interval:g}s"
                f"   {datetime.now().strftime('%I:%M:%S %p')}", style="dim")
    head.append("   Ctrl-C to stop", style="dim italic")
    header = Panel(head, box=BOX, border_style="cyan", padding=(0, 1))

    by_node: dict[str, list[dict]] = {}
    for p in ports:
        by_node.setdefault(p["node"]["name"], []).append(p)

    panels = []
    for node, plist in by_node.items():
        t = Table(box=box.SIMPLE_HEAD, header_style="bold", expand=False, pad_edge=False)
        t.add_column("port", style="bold")
        t.add_column("read", no_wrap=True)
        t.add_column("write", no_wrap=True)
        t.add_column("trend", no_wrap=True)
        if peaks:
            t.add_column("peak r / w MB/s", justify="right", no_wrap=True)
        for p in plist:
            key = (node, p["name"])
            raw = p["statistics"]["throughput_raw"]
            when = parse_ts(p["statistics"]["timestamp"])
            mr = port_meters.setdefault((key, "read"), Meter())
            mw = port_meters.setdefault((key, "write"), Meter())
            rd, wr = mr.update(raw["read"], when), mw.update(raw["write"], when)
            scale = port_scale(p, mr, mw)
            total = [a + b for a, b in zip(mr.history, mw.history)]
            link = f"{p['speed'] / 1000:g}G" if p.get("speed") else ""
            cells: list[Text | str] = [Text.assemble((p["name"], "bold"), (f"  {link}", "dim")),
                     rate_cell(rd, scale, G_DOWN, "cyan", wide),
                     rate_cell(wr, scale, G_UP, "magenta", wide),
                     sparkline(total)]
            if peaks:
                cells.append(f"{mr.peak / 1e6:6.1f} / {mw.peak / 1e6:6.1f}"
                             if mr.peak or mw.peak else "-")
            t.add_row(*cells)
        panels.append(Panel(t, title=f"[bold]{node}[/]", title_align="left", box=BOX,
                            border_style="blue"))
    if not panels:
        panels.append(Panel(Text("no ports with throughput counters matched", style="dim"),
                            box=BOX, border_style="blue"))

    m = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False)
    m.add_column("")
    m.add_column("destination")
    m.add_column("source")
    m.add_column("state")
    m.add_column("transfer")
    m.add_column("moved", justify="right")
    m.add_column("rate", no_wrap=True)
    if not mirrors:
        m.add_row(Text(G_IDLE, style="dim"), Text("no SnapMirror relationships", style="dim"),
                  "", "", "", "", "")
    link_scale = max([FLOOR_BPS] + [p["speed"] * 1e6 / 8 for p in ports if p.get("speed")])
    for r in mirrors:
        tr = r.get("transfer", {})
        moved = tr.get("bytes_transferred")
        running = tr.get("state") == "transferring"
        meter = mirror_meters.setdefault(r["uuid"], Meter())
        rt = meter.update(moved, time.time()) if moved is not None and running else None
        if not running:
            meter.last = None
        healthy = bool(r.get("healthy"))
        glyph = Text(G_BUSY, style="bold cyan") if running else (
            Text(G_OK, style="green") if healthy else Text(G_BAD, style="bold red"))
        state = str(r.get("state", "-"))
        rate_txt = Text()
        if running:
            rate_txt.append_text(bar(rt, link_scale))
            rate_txt.append(f" {fmt(rt).strip()}" if rt is not None else " waiting...",
                            style="bold" if rt is not None else "dim")
        else:
            rate_txt.append("-", style="dim")
        m.add_row(glyph, r["destination"]["path"], r["source"]["path"],
                  Text(state, style=STATE_STYLE.get(state, "white")),
                  Text(str(tr.get("state", "idle")), style="cyan" if running else "dim"),
                  f"{moved / 1e9:,.1f} GB" if moved is not None else "-", rate_txt)
    mirror_panel = Panel(m, title="[bold]SnapMirror[/] [dim](this cluster is the destination)[/]",
                         title_align="left", box=BOX, border_style="magenta")
    return Group(header, *panels, mirror_panel)


def summary_panel(n: int, elapsed: float, short: str, port_meters: dict,
                  mirror_meters: dict) -> Panel:
    t = Table(box=box.SIMPLE_HEAD, header_style="bold", pad_edge=False)
    t.add_column("node", no_wrap=True)
    t.add_column("port", style="bold", no_wrap=True)
    t.add_column("dir", no_wrap=True)
    for head in ("avg MB/s", "avg Mbit/s", "peak MB/s", "peak Mbit/s"):
        t.add_column(head, justify="right", no_wrap=True)

    def nums(m: Meter) -> list[str]:
        av, pk = m.average, m.peak or None
        return [f"{av / 1e6:.1f}" if av is not None else "-",
                f"{av * 8 / 1e6:.1f}" if av is not None else "-",
                f"{pk / 1e6:.1f}" if pk else "-", f"{pk * 8 / 1e6:.1f}" if pk else "-"]

    for (key, direction), meter in sorted(port_meters.items()):
        glyph, colour = (G_DOWN, "cyan") if direction == "read" else (G_UP, "magenta")
        t.add_row(key[0], key[1], Text(f"{glyph} {direction}", style=colour), *nums(meter))
    for uuid, meter in mirror_meters.items():
        if meter.average is not None:          # only mirrors that actually transferred
            t.add_row("mirror", uuid[:8], Text(f"{G_BUSY} copy", style="cyan"), *nums(meter))
    return Panel(t, title=f"[bold]Summary[/] [dim]{n} readings over {elapsed:.0f}s on {short}[/]",
                 title_align="left", box=BOX, border_style="green")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ntap-bw",
        description="Live throughput of an ONTAP cluster's network ports and SnapMirror "
                    "transfers (read-only).",
        epilog=f"{ABOUT}\n{CREDENTIALS_HELP}\n{EXAMPLES}",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("cluster", metavar="CLUSTER",
                   help="cluster management address: DNS name or IP")
    p.add_argument("--ports", metavar="LIST",
                   help="comma-separated port names to watch, e.g. a0a,a0a-100 "
                        "(default: every port that is up)")
    p.add_argument("--include-cluster", action="store_true",
                   help="without --ports, also watch the cluster interconnect ports")
    p.add_argument("--interval", type=float, default=5.0, metavar="SECONDS",
                   help="seconds between readings (default: 5, minimum 1)")
    p.add_argument("--count", type=int, default=0, metavar="N",
                   help="stop after N readings (default: 0 = until Ctrl-C)")
    tls = p.add_argument_group("TLS")
    tls.add_argument("--ca-bundle", metavar="FILE",
                     help="CA certificate file to check the cluster's HTTPS certificate against")
    tls.add_argument("--insecure", action="store_true",
                     help="do not check the cluster's HTTPS certificate")
    add_credential_args(p)
    return p


def connect(args: argparse.Namespace) -> tuple[Rest, str] | None:
    """Log in and check the cluster answers; (client, short name) or None after an error."""
    verify: bool | str = args.ca_bundle or True
    if args.insecure:
        verify = False
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        console.print("  [bold yellow]![/] --insecure: the cluster's certificate is not checked")
    try:
        creds = get_credentials(args.cluster, args.secret_path, args.user)
    except CredentialError as err:
        bad(str(err))
        return None
    host = creds.host or args.cluster
    rest = Rest(host, creds.username, creds.password, verify)
    try:
        r = rest.get("/cluster", {"fields": "name,version.full"})
    except requests.exceptions.SSLError as err:
        bad(f"TLS check of {host} failed ({err}); use --ca-bundle, or --insecure on a "
            f"trusted network")
        return None
    except requests.RequestException as err:
        bad(f"cannot reach {host}: {err}")
        return None
    if not r.ok:
        bad(f"login to {host} as {creds.username} failed: {error_text(r)}")
        return None
    info = r.json()
    console.print(f"  [bold green]✔[/] logged in as [bold]{creds.username}[/] "
                  f"[dim]({creds.source})[/] · cluster [bold]{info.get('name', host)}[/] · "
                  f"{info.get('version', {}).get('full', '').split(':')[0]}")
    return rest, info.get("name") or short_name(args.cluster)


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    args = p.parse_args(argv)
    interval = max(1.0, args.interval)

    connected = connect(args)
    if connected is None:
        return 2
    rest, name = connected

    port_meters: dict = {}
    mirror_meters: dict = {}
    started = time.time()
    n = 0
    try:
        with Live(console=console, refresh_per_second=4) as live:
            while True:
                ports = read_ports(rest, args.ports, args.include_cluster)
                mirrors = read_mirrors(rest)
                n += 1
                live.update(build_view(ports, port_meters, mirrors, mirror_meters,
                                       started, name, n, interval))
                if args.count and n >= args.count:
                    break
                time.sleep(interval)
    except KeyboardInterrupt:
        pass
    except (Abort, requests.RequestException) as err:
        bad(str(err))
        return 1

    console.print()
    console.print(summary_panel(n, time.time() - started, name, port_meters, mirror_meters))
    return 0


if __name__ == "__main__":
    sys.exit(main())
