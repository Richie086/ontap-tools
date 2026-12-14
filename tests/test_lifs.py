"""Offline tests for ntap-lifs: profile loading and defaults, short names, probe parsing,
the ping dialects and the SSH host key policy. Nothing here connects to a cluster."""
import ipaddress
import pathlib

import paramiko
import pytest

from ontap_tools import lifs as m

ROOT = pathlib.Path(__file__).resolve().parent.parent


def write(tmp_path, text: str) -> str:
    p = tmp_path / "lifs.toml"
    p.write_text(text, encoding="utf-8")
    return str(p)


# ------------------------------------------------------------------ defaults
def test_defaults_without_a_profile(tmp_path):
    p = m.load_profile("cluster-a", str(tmp_path / "missing.toml"))
    assert p.cluster == "cluster-a"
    assert p.label == "CLUSTER-A"
    assert p.secret_path == "" and p.host == ""
    assert p.probes == {} and p.jumbo_probes == {}
    assert p.no_local == [m.LINK_LOCAL]
    assert p.expected_down_ports == set()


def test_cluster_name_is_shortened_and_lowered():
    assert m.Profile(cluster="CLUSTER-A.example.test").cluster == "cluster-a"
    assert m.Profile(cluster="192.0.2.10").cluster == "192.0.2.10"


def test_link_local_is_always_skipped_for_local_checks():
    p = m.Profile(cluster="c", no_local=["198.51.100.0/24"])
    assert p.no_local == [m.LINK_LOCAL, "198.51.100.0/24"]
    assert m.Profile(cluster="c", no_local=[m.LINK_LOCAL]).no_local == [m.LINK_LOCAL]


# ------------------------------------------------------------- loading a file
EXAMPLE = """
[clusters.cluster-a]
label = "ALPHA"
host = "alpha.example.test"
secret_path = "secret/ontap/alpha-ro"
no_local = ["198.51.100.0/24"]
expected_down_ports = ["e0f"]

[clusters.cluster-a.probes]
"198.51.100.0/24" = "198.51.100.254"

[clusters.cluster-a.jumbo_probes]
"198.51.100.0/24" = "198.51.100.40"

[clusters.cluster-a.svm_short]
"cluster-a-nas" = "nas"
"""


def test_profile_loads_from_toml(tmp_path):
    p = m.load_profile("cluster-a.example.test", write(tmp_path, EXAMPLE))
    assert p.label == "ALPHA"
    assert p.host == "alpha.example.test"
    assert p.secret_path == "secret/ontap/alpha-ro"
    assert p.probes == {"198.51.100.0/24": "198.51.100.254"}
    assert p.jumbo_probes == {"198.51.100.0/24": "198.51.100.40"}
    assert "198.51.100.0/24" in p.no_local
    assert p.expected_down_ports == {"e0f"}
    assert p.short_svm("cluster-a-nas") == "nas"


def test_other_clusters_in_the_file_are_not_used(tmp_path):
    p = m.load_profile("cluster-b", write(tmp_path, EXAMPLE))
    assert p.label == "CLUSTER-B" and p.probes == {}


def test_unknown_setting_is_an_error(tmp_path):
    path = write(tmp_path, '[clusters.cluster-a]\nprobez = {}\n')
    with pytest.raises(ValueError, match="probez"):
        m.load_profile("cluster-a", path)


def test_bad_address_in_profile_is_an_error(tmp_path):
    path = write(tmp_path, '[clusters.cluster-a.probes]\n"198.51.100.0/24" = "not-an-ip"\n')
    with pytest.raises(ValueError):
        m.load_profile("cluster-a", path)


def test_fallback_used_only_when_the_file_has_no_section(tmp_path):
    fb = m.Profile(cluster="cluster-a", label="FALLBACK")
    assert m.load_profile("cluster-a", str(tmp_path / "none.toml"), fb) is fb
    assert m.load_profile("cluster-a", write(tmp_path, EXAMPLE), fb).label == "ALPHA"


def test_config_path_order(monkeypatch):
    monkeypatch.setenv(m.CONFIG_ENV, "/from/env.toml")
    assert m.config_path("/from/arg.toml") == "/from/arg.toml"
    assert m.config_path(None) == "/from/env.toml"
    monkeypatch.delenv(m.CONFIG_ENV)
    assert m.config_path(None).endswith("lifs.toml")


def test_example_file_in_the_repo_loads():
    p = m.load_profile("example-cluster", str(ROOT / "examples" / "lifs.example.toml"))
    assert p.label == "EXAMPLE"
    assert p.probes and p.jumbo_probes and p.svm_short and p.secret_path


# ------------------------------------------------------------------ names
def test_short_node_drops_the_cluster_prefix_in_any_case():
    p = m.Profile(cluster="cluster-a")
    assert p.short_node("CLUSTER-A-N1") == "N1"
    assert p.short_node("cluster-a-n2") == "n2"
    assert p.short_node("other-N1") == "other-N1"


def test_short_svm_rules():
    p = m.Profile(cluster="cluster-a", svm_short={"special": "sp"})
    assert p.short_svm("special") == "sp"
    assert p.short_svm("Cluster") == "cluster"
    assert p.short_svm("CLUSTER-A") == "mgmt"          # the admin SVM
    assert p.short_svm("cluster-a-vm") == "vm"


# ------------------------------------------------------------ probes / helpers
def test_parse_map_merges_over_the_profile_values():
    base = {"198.51.100.0/24": "198.51.100.254"}
    out = m.parse_map(["203.0.113.0/24=203.0.113.9"], base)
    assert out == {"198.51.100.0/24": "198.51.100.254", "203.0.113.0/24": "203.0.113.9"}
    assert base == {"198.51.100.0/24": "198.51.100.254"}      # input untouched
    assert m.parse_map(["198.51.100.0/24=198.51.100.1"], base)["198.51.100.0/24"] == "198.51.100.1"


@pytest.mark.parametrize("item", ["198.51.100.0/24", "bad=198.51.100.1", "198.51.100.0/24=x"])
def test_parse_map_rejects_bad_items(item):
    with pytest.raises(ValueError):
        m.parse_map([item], {})


def test_subnet_and_lookup():
    lif = {"address": "198.51.100.17", "netmask-length": 24}
    net = m.subnet_of(lif)
    assert net == ipaddress.ip_network("198.51.100.0/24")
    assert m.lookup({"198.51.100.0/24": "198.51.100.254"}, net) == "198.51.100.254"
    assert m.lookup({"203.0.113.0/24": "203.0.113.1"}, net) is None


def test_services_for():
    assert m.services_for({"service-policy": "default-management", "data-protocol": "none"}) \
        == ["management"]
    assert m.services_for({"service-policy": "x", "data-protocol": "nfs,cifs"}) == ["nfs", "cifs"]
    assert m.services_for({"service-policy": "x", "data-protocol": "iscsi"}) == ["iscsi"]
    assert m.services_for({"service-policy": "x", "data-protocol": "none"}) == []


def test_ping_command_per_platform():
    assert m.ping_command("192.0.2.1", "Linux") == ["ping", "-c", "3", "-W", "1", "192.0.2.1"]
    assert m.ping_command("192.0.2.1", "Darwin")[3:5] == ["-W", "1000"]
    assert m.ping_command("192.0.2.1", "Windows")[1:5] == ["-n", "3", "-w", "1000"]


# ------------------------------------------------------------------ ssh keys
def test_accept_new_policy_records_the_key(tmp_path):
    path = tmp_path / "ssh" / "known_hosts"
    client = paramiko.SSHClient()
    pkey = paramiko.RSAKey.generate(1024)
    m.AcceptNewPolicy(str(path)).missing_host_key(client, "cluster1.example.test", pkey)
    line = path.read_text().strip()
    assert line == f"cluster1.example.test ssh-rsa {pkey.get_base64()}"
    assert client.get_host_keys().lookup("cluster1.example.test")


def test_strict_host_key_flag_parses():
    args = m.build_parser().parse_args(["c1", "--strict-host-key", "--known-hosts", "/x"])
    assert args.strict_host_key and args.known_hosts == "/x"


# ------------------------------------------------------------------ main
def test_main_uses_the_fallback_profile_and_its_secret_path(monkeypatch, tmp_path):
    monkeypatch.setenv(m.CONFIG_ENV, str(tmp_path / "none.toml"))
    fb = m.Profile(cluster="cluster-a", secret_path="secret/ontap/custom-ro")
    got = {}

    def fake_credentials(cluster, secret_path=None, user=None, default_secret_path=None):
        got["path"] = default_secret_path
        raise SystemExit(0)           # stop before any connection is made

    monkeypatch.setattr(m, "get_credentials", fake_credentials)
    with pytest.raises(SystemExit):
        m.main(["cluster-a", "--plain", "--json"], fallback=fb)
    assert got["path"] == "secret/ontap/custom-ro"
    assert m.PROFILE is fb


def test_main_without_credentials_exits_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv(m.CONFIG_ENV, str(tmp_path / "none.toml"))
    for name in ("ONTAP_SECRET_PATH", "ONTAP_USER", "ONTAP_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert m.main(["cluster-a", "--plain"]) == 2
    assert "no credentials" in capsys.readouterr().err
