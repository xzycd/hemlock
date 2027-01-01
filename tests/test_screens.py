import importlib.util
import os
import re

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _screens():
    spec = importlib.util.spec_from_file_location("screens", os.path.join(ROOT, "tools", "screens.py"))
    screens = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(screens)
    return screens


SCREENS = _screens()


@pytest.mark.parametrize("name", sorted(SCREENS.SCREENS))
def test_the_readme_screens_match_the_current_output(name):
    """The README shows real output. Anything that changes the report changes
    these, so re-run `python3 tools/screens.py` and look at the result."""
    on_disk = open(os.path.join(ROOT, "docs", f"{name}.svg"), encoding="utf-8").read()
    assert SCREENS.render(name) == on_disk, "stale screen: run `python3 tools/screens.py`"


def test_rendering_twice_gives_the_same_bytes():
    assert SCREENS.render("scan") == SCREENS.render("scan")


@pytest.mark.parametrize("name", sorted(SCREENS.SCREENS))
def test_the_screens_are_safe_for_a_github_readme(name):
    """GitHub serves a README image through an <img>, which runs no script and
    fetches nothing, so anything like that would show up as a broken frame."""
    text = open(os.path.join(ROOT, "docs", f"{name}.svg"), encoding="utf-8").read()
    for banned in ("<script", "foreignObject", "href", "@import", "url(", "@font-face", "\033"):
        assert banned not in text, f"{name}.svg contains {banned!r}"
    width = int(re.search(r'width="(\d+)"', text).group(1))
    assert width < 900, "too wide to stay legible once a phone scales it down"


def test_the_readme_shows_both_screens():
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert "docs/scan.svg" in readme and "docs/check.svg" in readme


def test_sgr_colour_and_bold_reach_the_cells():
    row = SCREENS.cells("\033[38;2;221;85;102m\033[1mab\033[0mc")
    assert row[0] == ("a", "#dd5566", None, True)
    assert row[2] == ("c", SCREENS.FOREGROUND, None, False)


def test_the_scan_screen_trims_to_one_package():
    text = open(os.path.join(ROOT, "docs", "scan.svg"), encoding="utf-8").read()
    assert ">colorz<" in text and ">C1<" in text
    assert ">analytics-helper<" not in text
