"""Vendored assets: the map page must not depend on third-party hosts."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "map"
VENDOR = MAP / "vendor"


@pytest.fixture(scope="module")
def agent():
    spec = importlib.util.spec_from_file_location(
        "holonet_netmap_agent_vendor", MAP / "netmap_agent.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_serves_allowed_vendor_file(agent):
    body, ctype = agent.vendor_asset("three/three.min.js")
    assert len(body) > 100_000  # real three.js build, not an empty stub
    assert ctype.startswith("application/javascript")


def test_serves_font_with_font_type(agent):
    _, ctype = agent.vendor_asset("fonts/orbitron-latin-700-normal.woff2")
    assert ctype == "font/woff2"


@pytest.mark.parametrize(
    "rel",
    [
        "../netmap_agent.py",          # escapes vendor dir
        "../../holonet/backend.py",    # escapes repo
        "three/../../index.html",      # traversal through a valid dir
        "three/missing.js",            # does not exist
        "SHA256SUMS",                  # allowed name, disallowed extension
        "../../../etc/passwd",
    ],
)
def test_refuses_traversal_and_unlisted_paths(agent, rel):
    assert agent.vendor_asset(rel) is None


def test_checksums_match_vendored_files():
    lines = (VENDOR / "SHA256SUMS").read_text().splitlines()
    assert lines, "manifest is empty"
    for line in lines:
        digest, rel = line.split(maxsplit=1)
        rel = rel.removeprefix("./")
        actual = hashlib.sha256((VENDOR / rel).read_bytes()).hexdigest()
        assert actual == digest, f"checksum mismatch: {rel}"


def test_every_vendored_file_is_in_manifest():
    listed = {
        line.split(maxsplit=1)[1].removeprefix("./")
        for line in (VENDOR / "SHA256SUMS").read_text().splitlines()
    }
    on_disk = {
        p.relative_to(VENDOR).as_posix()
        for p in VENDOR.rglob("*")
        if p.is_file() and p.name != "SHA256SUMS"
    }
    assert on_disk == listed


def test_map_page_has_no_external_resource_urls():
    html = (MAP / "index.html").read_text(encoding="utf-8")
    external = re.findall(r'(?:src|href)\s*=\s*["\'](https?:|//)', html)
    assert external == [], f"external resources referenced: {external}"
