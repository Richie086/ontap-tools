"""Offline tests for ntap-bw: rate maths, port selection and the read-only client.
Nothing here connects to a cluster."""
import pytest
import requests

from ontap_tools import bw


def test_rate_is_bytes_per_second():
    assert bw.rate(1000, 6000, 10.0, 15.0) == 1000.0


def test_rate_rejects_counter_reset_and_zero_time():
    assert bw.rate(6000, 1000, 10.0, 15.0) is None
    assert bw.rate(1000, 2000, 10.0, 10.0) is None


def test_meter_tracks_peak_and_average():
    m = bw.Meter()
    assert m.update(0, 0.0) is None            # first reading has nothing to compare
    assert m.update(1000, 1.0) == 1000.0
    assert m.update(5000, 2.0) == 4000.0
    assert m.peak == 4000.0
    assert m.average == 2500.0                 # 5000 bytes over 2 seconds


def test_meter_ignores_a_reset():
    m = bw.Meter()
    m.update(5000, 0.0)
    assert m.update(100, 1.0) is None
    assert m.update(1100, 2.0) == 1000.0


def test_fmt_shows_both_units():
    assert "125.0 MB/s" in bw.fmt(125e6) and "1000.0 Mbit/s" in bw.fmt(125e6)
    assert bw.fmt(None).strip() == "-"


def test_parse_ts():
    assert bw.parse_ts("2026-11-20T05:01:32Z") == 1795150892.0


def test_port_scale_uses_link_speed_else_peak():
    m = bw.Meter()
    m.peak = 50e6
    assert bw.port_scale({"speed": 10000}, m) == 10000 * 1e6 / 8
    assert bw.port_scale({}, m) == 50e6
    assert bw.port_scale({}, bw.Meter()) == bw.FLOOR_BPS


def port(name, ipspace=None, stats=True):
    p = {"name": name, "node": {"name": "n1"}}
    if ipspace:
        p["broadcast_domain"] = {"ipspace": {"name": ipspace}}
    if stats:
        p["statistics"] = {"throughput_raw": {"read": 1, "write": 2},
                           "timestamp": "2026-11-20T05:01:32Z"}
    return p


def test_select_ports_skips_cluster_ipspace_and_ports_without_counters():
    recs = [port("e0a", "Cluster"), port("a0a", "Default"), port("e0M"), port("e0z", stats=False)]
    assert [p["name"] for p in bw.select_ports(recs, False, False)] == ["a0a", "e0M"]
    assert [p["name"] for p in bw.select_ports(recs, False, True)] == ["e0a", "a0a", "e0M"]
    # an explicit --ports list is taken as asked, Cluster IPspace included
    assert [p["name"] for p in bw.select_ports(recs, True, False)] == ["e0a", "a0a", "e0M"]


class FakeResponse:
    ok = True
    status_code = 200

    def __init__(self, records):
        self._records = records

    def json(self):
        return {"records": self._records}


class FakeRest:
    def __init__(self, records):
        self.records = records
        self.calls = []

    def get(self, path, params, tries=3):
        self.calls.append((path, params))
        return FakeResponse(self.records)


def test_read_ports_filters_by_name_or_state():
    rest = FakeRest([port("a0a", "Default")])
    bw.read_ports(rest, "a0a, a0a-100")
    assert rest.calls[-1][1]["name"] == "a0a|a0a-100" and "state" not in rest.calls[-1][1]
    bw.read_ports(rest, None)
    assert rest.calls[-1][1]["state"] == "up" and "name" not in rest.calls[-1][1]


def test_rest_client_only_gets_and_retries_dropped_connections(monkeypatch):
    rest = bw.Rest("cluster.example.test", "u", "p")
    assert not hasattr(rest, "post") and not hasattr(rest, "call")
    tries = []

    def flaky_get(url, params, timeout):
        tries.append(url)
        if len(tries) == 1:
            raise requests.ConnectionError("idle connection closed")
        return FakeResponse([])

    monkeypatch.setattr(rest.s, "get", flaky_get)
    monkeypatch.setattr(bw.time, "sleep", lambda s: None)
    assert rest.get("/cluster", {}).ok
    assert tries == ["https://cluster.example.test/api/cluster"] * 2


def test_tls_is_verified_by_default():
    assert bw.Rest("h", "u", "p").s.verify is True
    args = bw.build_parser().parse_args(["cluster1"])
    assert args.insecure is False and args.ca_bundle is None


def test_build_view_renders_without_a_cluster():
    meters, mmeters = {}, {}
    mirrors = [{"uuid": "abcdef12-0000", "source.path": "x",
                "source": {"path": "svm1:vol1"}, "destination": {"path": "svm2:vol1"},
                "state": "snapmirrored", "healthy": True,
                "transfer": {"state": "transferring", "bytes_transferred": 10}}]
    view = bw.build_view([port("a0a", "Default")], meters, mirrors, mmeters, 0.0, "c1", 1)
    bw.console.print(view)                      # must not raise
    assert ((("n1", "a0a"), "read") in meters) and "abcdef12-0000" in mmeters


@pytest.mark.parametrize("argv", [["c1", "--interval", "0.1"], ["c1"]])
def test_parser_accepts_basic_arguments(argv):
    assert bw.build_parser().parse_args(argv).cluster == "c1"
