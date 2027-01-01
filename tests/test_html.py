"""The HTML report. Everything in it was written by somebody else, so most of
these are about what a hostile package name or evidence string cannot do."""

import base64
import hashlib
import os
import re
import shutil

import pytest

from hemlock import cli, scan
from hemlock import html as page
from hemlock.model import RULES, Finding, Package
from hemlock.policy import Policy
from hemlock.score import score_package
from hemlock.ui import PALETTE

FIXTURE = os.path.join(os.path.dirname(__file__), "..", "examples", "compromised-app")
HOSTILE = '"><script>alert(1)</script><img src=x onerror=alert(2)>'


@pytest.fixture(scope="module")
def fixture_page():
    return page.as_html(scan.run(os.path.abspath(FIXTURE), Policy()), fail_on="high")


def hostile_report():
    pkg = Package("npm", f"evil{HOSTILE}", version=f"1.0.0{HOSTILE}", origin=f"lock{HOSTILE}",
                  resolved="javascript:alert(3)")
    findings = [Finding(RULES["HEM101"], pkg, [f"evidence {HOSTILE}", "see https://attacker.example/x"]),
                Finding(RULES["HEM201"], pkg, ["postinstall: </style></script><!--"])]
    v = score_package(pkg, findings)
    return scan.Report(root=".", subject=f"subject{HOSTILE}", manifests=["package-lock.json"],
                       packages=[pkg], verdicts=[v], warnings=[f"warning {HOSTILE}"])


def test_hostile_text_is_escaped_everywhere():
    doc = page.as_html(hostile_report())
    assert "<script>alert" not in doc
    assert "<img" not in doc
    assert "onerror=alert" not in doc.replace("onerror=alert(2)&gt;", "")
    assert doc.count("<script>") == 1, "only the page's own script block"
    assert "</style></script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc


def test_no_report_text_reaches_the_script_block():
    doc = page.as_html(hostile_report())
    script = re.search(r"<script>(.*?)</script>", doc, re.S).group(1)
    assert script == page.SCRIPT


def test_only_https_registry_and_osv_pages_are_linked():
    doc = page.as_html(hostile_report())
    hrefs = re.findall(r'href="([^"]*)"', doc)
    assert hrefs, "the registry page is still linked"
    for href in hrefs:
        assert href.startswith(("https://www.npmjs.com/", "https://pypi.org/", "https://osv.dev/", "#")), href
    assert "javascript:" not in doc.split("<body>")[1].replace("javascript:alert(3)", "")
    assert 'href="https://attacker.example' not in doc


def test_safe_link_refuses_anything_off_the_list():
    assert page.safe_link("http://www.npmjs.com/package/x", "x") == "x"
    assert page.safe_link("https://evil.example/", "x") == "x"
    assert page.safe_link("https://user@www.npmjs.com/", "x") == "x"
    assert page.safe_link("javascript:alert(1)", "x") == "x"
    assert 'href="https://pypi.org/project/a/"' in page.safe_link("https://pypi.org/project/a/", "a")


def test_advisory_ids_in_evidence_link_to_osv():
    assert 'href="https://osv.dev/vulnerability/MAL-2025-46969"' in page._evidence("see MAL-2025-46969")


def _policy(doc):
    return re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', doc).group(1)


def _sha(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def test_the_policy_is_strict_and_pins_the_inline_blocks(fixture_page):
    policy = _policy(fixture_page)
    assert "default-src 'none'" in policy
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
    assert "base-uri 'none'" in policy and "form-action 'none'" in policy
    style = re.search(r"<style>(.*?)</style>", fixture_page, re.S).group(1)
    script = re.search(r"<script>(.*?)</script>", fixture_page, re.S).group(1)
    assert f"style-src '{_sha(style)}'" in policy
    assert f"script-src '{_sha(script)}'" in policy


def test_nothing_is_fetched(fixture_page):
    assert not re.search(r"""(?:src|srcset|poster|data)\s*=\s*["']?\s*(?:https?:)?//""", fixture_page, re.I)
    assert not re.search(r"""<link\b""", fixture_page, re.I)
    assert not re.search(r"url\(\s*['\"]?(?:https?:)?//", fixture_page, re.I)
    assert "@import" not in fixture_page
    assert " style=" not in fixture_page, "inline style attributes would need unsafe-inline"


def test_the_page_leads_with_the_verdict_then_the_campaign(fixture_page):
    verdict = fixture_page.index("4 packages ship the same install payload as each other.")
    matrix = fixture_page.index('class="matrix"')
    first = fixture_page.index('class="pkg ')
    assert verdict < matrix < first
    assert "campaign 73 + install 18 = 91" in fixture_page, "the arithmetic is shown"
    assert "Remove every package named here in one go" in fixture_page, "and the fix"
    assert "exit 1" in fixture_page


def test_campaign_members_point_at_the_campaign(fixture_page):
    assert fixture_page.count("separate owners") == 1
    assert 'see <a href="#c1">C1</a> above, column 1' in fixture_page


def test_low_results_start_folded_and_the_rest_open(fixture_page):
    tags = re.findall(r'<details class="pkg sev-(\w+)"[^>]*?( open)?>', fixture_page)
    assert tags
    for sev, opened in tags:
        assert bool(opened) == (sev not in ("low", "clean")), sev


def test_a_clean_scan_says_what_it_did_not_check():
    doc = page.as_html(scan.Report(root="/tmp/app", manifests=["package-lock.json"]))
    assert "nothing flagged" in doc and "did not run" in doc


def test_body_text_is_legible_in_both_themes():
    for theme in page.THEMES.values():
        assert page.contrast(theme["text"], theme["bg"]) >= 4.5
        for name in ("accent", "critical", "high", "medium", "low", "clean", "dim", "rule"):
            assert page.contrast(page.legible(PALETTE[name][0], theme["bg"], 4.5), theme["bg"]) >= 4.5, name


def test_the_diff_page_marks_changes(tmp_path):
    from hemlock import diff
    report = diff.run([], [Package("npm", "colorz", version="1.0.4")], Policy(), str(tmp_path),
                      labels=("main", "PR"))
    doc = page.as_html_diff(report)
    assert "main → PR" in doc and 'class="chg added"' in doc


@pytest.fixture
def project(tmp_path):
    dest = tmp_path / "app"
    shutil.copytree(os.path.abspath(FIXTURE), dest)
    return str(dest)


@pytest.mark.parametrize("fmt", ["html", "json", "terminal"])
def test_output_writes_the_file_and_keeps_the_exit_code(project, tmp_path, capsys, fmt):
    target = tmp_path / f"report.{fmt}"
    code = cli.main(["scan", project, "--format", fmt, "--output", str(target), "--no-logo"])
    assert code == 1, "the fixture fails at the default threshold, file or no file"
    assert capsys.readouterr().out == ""
    text = target.read_text(encoding="utf-8")
    assert "fs-metadata" in text
    assert "\033[" not in text


def test_output_with_failing_switched_off_exits_zero(project, tmp_path):
    target = tmp_path / "r.html"
    assert cli.main(["scan", project, "--format", "html", "--output", str(target), "--fail-on", "never"]) == 0
    assert target.read_text().startswith("<!DOCTYPE html>")


def test_an_unwritable_output_is_an_error(project, tmp_path, capsys):
    code = cli.main(["scan", project, "--format", "html", "--output", str(tmp_path / "missing" / "r.html")])
    assert code == 2
    assert "could not write" in capsys.readouterr().err


def test_a_dash_output_is_stdout(project, tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scan", project, "--format", "json", "--output", "-"]) == 1
    assert '"tool": "hemlock"' in capsys.readouterr().out
    assert not (tmp_path / "-").exists()


def test_check_and_diff_take_html_too(tmp_path, capsys):
    target = tmp_path / "check.html"
    assert cli.main(["check", "requsts", "--ecosystem", "pypi", "--format", "html",
                     "--output", str(target), "--fail-on", "never"]) == 0
    assert "requsts" in target.read_text()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    old, new = tmp_path / "a" / "requirements.txt", tmp_path / "b" / "requirements.txt"
    old.write_text("flask==2.0.0\n")
    new.write_text("flask==2.0.0\nrequsts==2.28.0\n")
    assert cli.main(["diff", str(old), str(new), "--format", "html", "--fail-on", "never"]) == 0
    assert "requsts" in capsys.readouterr().out
