"""The scanner compiles its patterns on first use and reads its bundle without the guard package."""

import re
import subprocess
import sys
from pathlib import Path

from brigade import memory_content_scan as scan


def test_import_compiles_nothing_and_skips_guard_package():
    src = str(Path(scan.__file__).parent.parent)
    code = (
        "import sys, brigade.memory_content_scan as m;"
        "assert m._bundle_patterns.cache_info().currsize == 0;"
        "assert 'brigade.guard' not in sys.modules, 'guard package imported'"
    )
    done = subprocess.run([sys.executable, "-c", code], env={"PYTHONPATH": src}, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_ascii_text_compiles_only_unicode_mode_patterns_until_non_ascii_text():
    scan._bundle_patterns.cache_clear()
    scan._injection_patterns.cache_clear()
    scan._rule_patterns.cache_clear()
    scan.scan_verdict(["plain ascii card title"])
    assert scan._bundle_patterns.cache_info().currsize == 2
    scan.scan_verdict(["café card"])
    assert scan._bundle_patterns.cache_info().currsize == 4


def test_pattern_attributes_keep_the_full_scan_order():
    inject, rules = scan._BUNDLE["injections"], scan._BUNDLE["rules"]
    expected = [(item["id"], False) for item in inject] + [(item["id"], True) for item in inject]
    assert [(name, bool(p.flags & re.ASCII)) for name, _, p in scan._INJECTIONS] == expected
    assert len(scan._INJECTIONS) == len(expected)
    full = expected + [(item["id"], False) for item in rules] + [(item["id"], True) for item in rules]
    assert [(name, bool(p.flags & re.ASCII)) for name, _, p in scan._RULES] == full
    assert scan._RULES[0][0] == scan._BUNDLE["injections"][0]["id"]


def test_bundle_falls_back_to_the_resource_api_without_a_file_beside_the_module(monkeypatch):
    monkeypatch.setattr(scan, "__file__", "/nonexistent/brigade/memory_content_scan.py")
    assert scan._read_bundle() == scan._BUNDLE_BYTES
