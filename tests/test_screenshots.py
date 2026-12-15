"""The README screenshot script renders from sample data only and keeps working."""
import importlib.util
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_screenshots_render_from_documentation_addresses_only(tmp_path):
    spec = importlib.util.spec_from_file_location("make_screenshots",
                                                  ROOT / "docs" / "make_screenshots.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    written = mod.main(tmp_path)
    assert sorted(p.name for p in written) == ["ntap-bw.svg", "ntap-lifs-watch.svg",
                                               "ntap-lifs.svg"]
    for path in written:
        svg = path.read_text(encoding="utf-8")
        assert svg.startswith("<svg")
        text = re.sub(r"&#160;", " ", " ".join(re.findall(r">([^<>]*)</text>", svg)))
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "169.254.")), ip
