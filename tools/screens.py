"""Render hemlock's own terminal output to SVG frames for the README.

Generated for the same reason as the banner: a screenshot goes stale the first
time a line of the report changes, and nobody notices. This runs the real CLI
on the bundled fixture with 24-bit colour, trims it to the part worth showing,
and draws the escape codes as SVG.

    python3 tools/screens.py

Writes docs/scan.svg and docs/check.svg.
"""

from __future__ import annotations

import contextlib
import html
import io
import itertools
import os
import re
import sys
import tempfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from banner import BACKDROP, MONO, PAD  # noqa: E402

from hemlock import cli  # noqa: E402
from hemlock.ui import ESCAPES, PALETTE  # noqa: E402

# The narrowest terminal the report fits without wrapping its own lines.
COLUMNS = 80
FONT = 16
CELL_W = FONT * 0.6
CELL_H = 22
BASELINE = 16
FOREGROUND = "#d6d6e0"
PROMPT = PALETTE["dim"][0]
SGR = re.compile(r"\033\[([0-9;]*)m")


def capture(argv: list[str], cwd: str) -> str:
    """Run the CLI in this process the way a person would see it in a
    24-bit terminal, with the clock replaced so the elapsed time is the same
    on every run."""
    env = {
        "COLUMNS": str(COLUMNS),
        "LINES": "50",
        "COLORTERM": "truecolor",
        "HEMLOCK_NO_ANIMATION": "1",
        "HEMLOCK_NO_LINKS": "1",
    }
    clock = itertools.count(0, 0.012)
    raw = io.BytesIO()
    out = io.TextIOWrapper(raw, encoding="utf-8")
    with (mock.patch.dict(os.environ, env), mock.patch("time.perf_counter", lambda: next(clock)),
          contextlib.chdir(cwd), contextlib.redirect_stdout(out),
          contextlib.redirect_stderr(io.StringIO())):
        code = cli.main([*argv, "--color", "always"])
    out.flush()
    if code not in (0, 1):
        raise RuntimeError(f"hemlock {' '.join(argv)} exited {code}")
    return raw.getvalue().decode("utf-8")


def blocks(text: str) -> list[list[str]]:
    """Split a report at its blank lines."""
    out, current = [], []
    for line in text.splitlines():
        if ESCAPES.sub("", line).strip():
            current.append(line)
        elif current:
            out.append(current)
            current = []
    if current:
        out.append(current)
    return out


def _package(block: list[str]) -> str | None:
    """The package name a result block is about, or None for anything else."""
    m = re.match(r"\s*▌ [█░]+\s+\d+\s+\w+\s+(\S+)", ESCAPES.sub("", block[0]))
    return m.group(1) if m else None


def trim_scan(text: str) -> list[list[str]]:
    """The header and campaign, one critical package, the tally and the exit
    line."""
    parts = blocks(text)
    first = next((i for i, b in enumerate(parts) if _package(b)), None)
    chosen = next((b for b in parts if _package(b) == "colorz"), None)
    if first is None or chosen is None:
        raise RuntimeError("the fixture scan no longer has the blocks this screen shows")
    verdict = [line for line in parts[-1] if "hemlock explain" not in ESCAPES.sub("", line)]
    return parts[:first] + [chosen, verdict]


SCREENS = {
    "scan": (["scan", "examples/compromised-app"], ROOT, trim_scan),
    "check": (["check", "lodash", "colorz", "pypi:requsts"], None, blocks),
}


def cells(line: str) -> list[tuple[str, str, str | None, bool]]:
    """One (char, fg, bg, bold) per column, read from SGR codes."""
    out = []
    fg, bg, bold = FOREGROUND, None, False
    pos = 0
    for m in itertools.chain(SGR.finditer(line), [None]):
        end = m.start() if m else len(line)
        out.extend((ch, fg, bg, bold) for ch in line[pos:end])
        if not m:
            break
        pos = m.end()
        codes = [int(c) for c in m.group(1).split(";") if c] or [0]
        i = 0
        while i < len(codes):
            c = codes[i]
            if c == 0:
                fg, bg, bold = FOREGROUND, None, False
            elif c == 1:
                bold = True
            elif c in (38, 48) and codes[i + 1:i + 2] == [2]:
                colour = "#{:02x}{:02x}{:02x}".format(*codes[i + 2:i + 5])
                fg, bg = (colour, bg) if c == 38 else (fg, colour)
                i += 4
            i += 1
    return out


# Drawn as shapes rather than text, so bars and rails join up whatever font
# the viewer ends up with. Each is (x, y, w, h) in fractions of a cell, plus
# an opacity; the light shade is a solid block seen through.
LINE = 0.07
SHAPES = {
    "█": [(0, 0.14, 1, 0.72, 1)],
    "░": [(0, 0.14, 1, 0.72, 0.3)],
    "▌": [(0, -0.02, 0.5, 1.04, 1)],
    "─": [(0, 0.5 - LINE / 2, 1, LINE, 1)],
    "│": [(0.5 - LINE / 2, -0.02, LINE, 1.04, 1)],
    "├": [(0.5 - LINE / 2, -0.02, LINE, 1.04, 1), (0.5, 0.5 - LINE / 2, 0.5, LINE, 1)],
    "└": [(0.5 - LINE / 2, 0, LINE, 0.5, 1), (0.5, 0.5 - LINE / 2, 0.5, LINE, 1)],
}


def _num(v: float) -> str:
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _row(row: list[tuple[str, str, str | None, bool]], top: float) -> list[str]:
    out = []
    for bg, run in itertools.groupby(enumerate(row), key=lambda t: t[1][2]):
        run = list(run)
        if bg:
            x = PAD + run[0][0] * CELL_W
            out.append(f'<rect x="{_num(x)}" y="{_num(top)}" width="{_num(len(run) * CELL_W)}" '
                       f'height="{CELL_H}" rx="2" fill="{bg}"/>')
    for (ch, fg), run in itertools.groupby(enumerate(row), key=lambda t: t[1][:2]):
        parts = SHAPES.get(ch, ())
        run = [col for col, _ in run]
        # A run of full-width pieces is one rectangle, not one per cell.
        spans = [(run[0], len(run))] if all(p[2] == 1 for p in parts) else [(c, 1) for c in run]
        for col, n in spans:
            for fx, fy, fw, fh, alpha in parts:
                op = "" if alpha == 1 else f' fill-opacity="{alpha}"'
                out.append(f'<rect x="{_num(PAD + (col + fx) * CELL_W)}" y="{_num(top + fy * CELL_H)}" '
                           f'width="{_num((fw + n - 1) * CELL_W)}" height="{_num(fh * CELL_H)}" '
                           f'fill="{fg}"{op}/>')

    def word(t):
        ch, fg, _, bold = t[1]
        return (ch.isspace() or ch in SHAPES, fg, bold)

    # Every word is placed at its own column and held to its width, so the
    # columns line up even in a monospace font a little narrower than 0.6em.
    for (skip, fg, bold), run in itertools.groupby(enumerate(row), key=word):
        if skip:
            continue
        run = list(run)
        text = html.escape("".join(t[1][0] for t in run))
        x = PAD + run[0][0] * CELL_W
        fit = f' textLength="{_num(len(run) * CELL_W)}"' if len(run) > 1 else ""
        weight = ' font-weight="700"' if bold else ""
        out.append(f'<text x="{_num(x)}" y="{_num(top + BASELINE)}"{fit}{weight} '
                   f'fill="{fg}">{text}</text>')
    return out


def svg(command: str, parts: list[list[str]]) -> str:
    lines = [[("$", PROMPT, None, False)] + cells(" " + command)]
    for part in parts:
        lines += [[]] + [cells(line) for line in part]
    # Wrapped where a terminal this wide would wrap it. A line the report
    # lets run long should look long here too, not widen the frame.
    rows = [line[i:i + COLUMNS] for line in lines for i in range(0, max(len(line), 1), COLUMNS)]
    w = round(COLUMNS * CELL_W + PAD * 2)
    h = round(len(rows) * CELL_H + PAD * 2)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" role="img" aria-label="{html.escape(command)}">',
        f'<rect width="{w}" height="{h}" rx="14" fill="{BACKDROP}"/>',
        f'<g font-family="{MONO}" font-size="{FONT}">',
    ]
    for r, row in enumerate(rows):
        out.extend(_row(row, PAD + r * CELL_H))
    out += ["</g>", "</svg>"]
    return "\n".join(out) + "\n"


def render(name: str) -> str:
    argv, cwd, trim = SCREENS[name]
    with tempfile.TemporaryDirectory() as empty:
        text = capture(argv, cwd or empty)
    return svg("hemlock " + " ".join(argv), trim(text))


if __name__ == "__main__":
    for name in SCREENS:
        target = os.path.join(ROOT, "docs", f"{name}.svg")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(render(name))
        print(f"wrote {os.path.relpath(target, ROOT)}")
