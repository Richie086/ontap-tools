#!/usr/bin/env python3
"""Render the README screenshots from made-up sample data, through the tools' own
display code. Nothing here contacts a cluster.

    python docs/make_screenshots.py            # writes docs/images/*.svg

All names are example.com / cluster1 and all addresses are from the documentation
ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or link-local.
"""
from __future__ import annotations

import io
import math
import sys
import time
import types
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from rich.console import Console

from ontap_tools import bw, lifs

OUT = Path(__file__).resolve().parent / "images"
HOST = "cluster1.example.com"


def recorder(width: int) -> Console:
    return Console(record=True, width=width, file=io.StringIO(), force_terminal=True,
                   color_system="truecolor", highlight=False)


# Sample wall clock for the time shown on screen: 9:42:12 AM on 2026-12-14 (local time).
SAMPLE_NOW = datetime(2026, 12, 14, 9, 42, 12)


@contextmanager
def sample_clock(module, at: datetime = SAMPLE_NOW):
    """Make module.time.strftime / module.datetime.now show a fixed local time."""
    clock = [at.timestamp()]
    real_time = module.time
    fake = types.SimpleNamespace(**{k: getattr(real_time, k) for k in dir(real_time)
                                    if not k.startswith("_")})
    fake.strftime = lambda fmt, t=None: real_time.strftime(
        fmt, t if t is not None else real_time.localtime(clock[0]))
    module.time = fake
    real_dt = getattr(module, "datetime", None)
    if real_dt is not None:
        module.datetime = types.SimpleNamespace(
            fromisoformat=datetime.fromisoformat,
            now=lambda: datetime.fromtimestamp(clock[0]))
    try:
        yield clock
    finally:
        module.time = real_time
        if real_dt is not None:
            module.datetime = real_dt


def save(console: Console, name: str, title: str, out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    path = out / name
    path.write_text(console.export_svg(title=title), encoding="utf-8")
    return path


# ---------------------------------------------------------------- ntap-bw ----
# (node, port, link speed in Mbit/s or None, base read MB/s, base write MB/s)
PORTS = [
    ("cluster1-01", "a0a", 25000, 1450, 310),
    ("cluster1-01", "a0a-100", None, 260, 95),
    ("cluster1-01", "a0a-200", None, 1180, 210),
    ("cluster1-01", "e0M", 1000, 0.4, 0.2),
    ("cluster1-02", "a0a", 25000, 420, 1720),
    ("cluster1-02", "a0a-100", None, 180, 140),
    ("cluster1-02", "a0a-200", None, 230, 1560),
    ("cluster1-02", "e0M", 1000, 0.3, 0.1),
]
MIRRORS = [
    ("svm1_dr:vol_projects", "svm1:vol_projects", "snapmirrored", True, "transferring", 900e6),
    ("svm1_dr:vol_home", "svm1:vol_home", "snapmirrored", True, "success", 0),
    ("svm2_dr:vol_vmstore", "svm2:vol_vmstore", "snapmirrored", True, "success", 0),
    ("svm2_dr:vol_archive", "svm2:vol_archive", "uninitialized", False, "failed", 0),
]
READINGS = 14
STEP = 5.0


def bw_view(out: Path) -> Path:
    clock = [1_797_000_000.0]
    real_time = bw.time
    bw.time = types.SimpleNamespace(time=lambda: clock[0], sleep=lambda s: None)
    con = recorder(150)
    real_console, bw.console = bw.console, con
    real_datetime = bw.datetime
    bw.datetime = types.SimpleNamespace(fromisoformat=datetime.fromisoformat,
                                        now=lambda: SAMPLE_NOW)
    try:
        counters = {(n, p): [5e12, 3e12] for n, p, *_ in PORTS}
        moved = {m[0]: 120e9 for m in MIRRORS}
        port_meters: dict = {}
        mirror_meters: dict = {}
        started = clock[0]
        view = None
        for i in range(1, READINGS + 1):
            clock[0] += STEP
            ports = []
            for k, (node, name, speed, rd, wr) in enumerate(PORTS):
                wave = 1 + 0.35 * math.sin(i / 2.0 + k)
                c = counters[(node, name)]
                c[0] += rd * 1e6 * wave * STEP
                c[1] += wr * 1e6 * (2 - wave) * STEP
                p = {"name": name, "node": {"name": node},
                     "statistics": {"throughput_raw": {"read": c[0], "write": c[1]},
                                    "timestamp": time.strftime(
                                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime(clock[0]))}}
                if speed:
                    p["speed"] = speed
                ports.append(p)
            mirrors = []
            for k, (dst, src, state, healthy, tstate, rate) in enumerate(MIRRORS):
                moved[dst] += rate * (1 + 0.2 * math.sin(i + k)) * STEP
                mirrors.append({"uuid": f"{0x3f9c2a71 + k * 0x1d4e5:08x}-5e1b-4c7a-9d20-6b8e4f0a1c3{k}",
                                "destination": {"path": dst}, "source": {"path": src},
                                "state": state, "healthy": healthy,
                                "transfer": {"state": tstate,
                                             "bytes_transferred": moved[dst]}})
            view = bw.build_view(ports, port_meters, mirrors, mirror_meters, started - 55,
                                 "cluster1", i, STEP)
        con.print(view)
        con.print()
        con.print(bw.summary_panel(READINGS, READINGS * STEP + 55, "cluster1",
                                   {k: v for k, v in port_meters.items() if k[0][1] != "e0M"},
                                   mirror_meters))
    finally:
        bw.time, bw.console, bw.datetime = real_time, real_console, real_datetime
    return save(con, "ntap-bw.svg", f"ntap-bw {HOST}", out)


# ---------------------------------------------------------------- ntap-lifs --
def lif(vserver, name, address, node, port, checks, home=None):
    return {"vserver": vserver, "lif": name, "address": address, "node": node, "port": port,
            "home": home or f"{node}:{port}",
            "checks": [{"check": c, "result": r, "detail": d} for c, r, d in checks]}


UP = ("state", "OK", "admin up, oper up")
HOME = ("home", "OK", "on home port")


def ifgrp(node, ports="e0c,e0d"):
    return ("ifgrp", "OK", f"a0a up ports {ports}")


def mgmt(name, address, node):
    return lif("cluster1", name, address, node, "e0M", [
        UP, HOME, ("ontap-ping", "OK", "-> 192.0.2.1"), ("local-ping", "OK", "ICMP from here"),
        ("local-tcp", "OK", "management tcp/22"), ("local-tcp", "OK", "management tcp/443")])


def clus(name, address, node, peers):
    return lif("Cluster", name, address, node, "e0a", [
        UP, HOME, *[("ontap-ping", "OK", f"-> {p} (cluster peer)") for p in peers],
        ("local", "SKIP", "subnet not routed to this machine")])


def nas(name, address, node, home=None):
    home_check = HOME if home is None else (
        "home", "WARN", f"NOT home: running on {node}:a0a-100, home is {home}")
    return lif("svm_nas", name, address, node, "a0a-100", [
        UP, home_check, ifgrp(node), ("ontap-ping", "OK", "-> 198.51.100.1"),
        ("local-ping", "OK", "ICMP from here"), ("local-tcp", "OK", "nfs tcp/2049"),
        ("local-tcp", "OK", "nfs tcp/111"), ("local-tcp", "OK", "cifs tcp/445")], home)


def iscsi(name, address, node, jumbo_ok=True, down=""):
    group = ("ifgrp", "WARN", f"a0a on {node} has ports down: {down}") if down else ifgrp(node)
    return lif("svm_iscsi", name, address, node, "a0a-200", [
        UP, HOME, group, ("ontap-ping", "OK", "-> 203.0.113.1"),
        ("ontap-jumbo", "OK" if jumbo_ok else "FAIL", "-> 203.0.113.50 8972 bytes DF"),
        ("local", "SKIP", "subnet not routed to this machine")])


RESULTS = [
    mgmt("cluster_mgmt", "192.0.2.10", "cluster1-01"),
    mgmt("cluster1-01_mgmt1", "192.0.2.11", "cluster1-01"),
    mgmt("cluster1-02_mgmt1", "192.0.2.12", "cluster1-02"),
    clus("cluster1-01_clus1", "169.254.20.11", "cluster1-01", ["169.254.20.21"]),
    clus("cluster1-02_clus1", "169.254.20.21", "cluster1-02", ["169.254.20.11"]),
    nas("lif_nas_n1", "198.51.100.21", "cluster1-01"),
    nas("lif_nas_n2", "198.51.100.22", "cluster1-01", home="cluster1-02:a0a-100"),
    iscsi("lif_iscsi_n1", "203.0.113.21", "cluster1-01"),
    iscsi("lif_iscsi_n2", "203.0.113.22", "cluster1-02", jumbo_ok=False, down="e0d"),
]
EVENTS = [{"time": '"12/14/2026 09:41:07"', "node": "cluster1-02",
           "event": '"net.ifgrp.lacp.link.inactive: ifgrp a0a, port e0d has transitioned '
                    'to an inactive state."'}]
PROFILE = lifs.Profile(cluster="cluster1", svm_short={"svm_nas": "nas", "svm_iscsi": "iscsi"})


def lifs_report(out: Path) -> Path:
    lifs.PROFILE = PROFILE
    con = recorder(140)
    with sample_clock(lifs):
        con.print(lifs.report_view(RESULTS, EVENTS, HOST, 60))
    return save(con, "ntap-lifs.svg", f"ntap-lifs {HOST}", out)


def lifs_watch(out: Path) -> Path:
    lifs.PROFILE = PROFILE
    with sample_clock(lifs, datetime(2026, 12, 14, 8, 39, 10)) as clock:
        return _lifs_watch(out, clock)


ALERT_TIMES = ["08:39:10", "08:39:12", "09:41:12", "09:41:12", "09:41:12", "09:42:12"]


def _lifs_watch(out: Path, clock: list[float]) -> Path:
    ui = lifs.RichUI(lifs.Alerter(None, None), HOST, 60, recorder(150))
    for at, (level, message) in zip(ALERT_TIMES, [
            ("INFO", f"watching {HOST} every 60s (Ctrl-C to stop)"),
            ("INFO", "baseline: 9 LIFs, 0 open issue(s)"),
            ("PROBLEM", "LACP event on cluster1-02: net.ifgrp.lacp.link.inactive: ifgrp a0a, "
                        "port e0d has transitioned to an inactive state."),
            ("WARNING", "svm_iscsi/lif_iscsi_n2  ifgrp: a0a on cluster1-02 has ports down: e0d"),
            ("PROBLEM", "svm_iscsi/lif_iscsi_n2  ontap-jumbo: -> 203.0.113.50 8972 bytes DF"),
            ("WARNING", "svm_nas/lif_nas_n2  home: NOT home: running on cluster1-01:a0a-100, "
                        "home is cluster1-02:a0a-100")]):
        clock[0] = datetime.strptime(f"2026-12-14 {at}", "%Y-%m-%d %H:%M:%S").timestamp()
        ui.alert(level, message)
    since = {(r["vserver"], r["lif"]): "08:39:12 AM" for r in RESULTS}
    since.update({("svm_iscsi", "lif_iscsi_n2"): "09:41:12 AM",
                  ("svm_nas", "lif_nas_n2"): "09:42:12 AM"})
    ui.pass_done(RESULTS, EVENTS, since)
    ui.pass_no, ui.last_pass, ui.remaining = 64, "09:42:12 AM", 23
    ui.started = time.time() - 3725
    con = recorder(150)
    con.print(ui.__rich__())
    return save(con, "ntap-lifs-watch.svg", f"ntap-lifs {HOST} --watch", out)


def main(out: Path = OUT) -> list[Path]:
    if not bw.UNICODE:
        print("warning: output encoding is not UTF-8, the images use ASCII glyphs "
              "(run with python -X utf8)", file=sys.stderr)
    return [bw_view(out), lifs_report(out), lifs_watch(out)]


if __name__ == "__main__":
    for written in main():
        print(written)
