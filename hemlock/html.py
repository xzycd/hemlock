"""A report as one HTML file, for people who were sent it rather than ran it.

Everything on the page came from a lockfile, a tarball or a registry, which
means somebody else wrote it. So every string is escaped on its way in, the
only links are https pages on the two registries and osv.dev, and the one
script block is a constant whose hash is pinned in the Content-Security-Policy
along with the stylesheet. Nothing is fetched: no fonts, no images, no script
from a host. The page reads the same with JavaScript off; the script only adds
the severity filter and the search box.

The wording is `report.py`'s and the colours are `ui.py`'s. This file decides
where they go on a page.
"""

from __future__ import annotations

import base64
import hashlib
import time
from html import escape
from urllib.parse import urlsplit

from . import __version__, brand
from .campaign import key_of
from .report import (
    CHANGE_MARK,
    CROWD_NAMES,
    LINK_RULES,
    MAX_CAMPAIGN_ROWS,
    MAX_LINK_COLUMNS,
    Removal,
    _campaign_note,
    _campaign_title,
    _campaign_tone,
    _crowds,
    _member_label,
    _member_score,
    _member_severity,
    _route,
    _subject,
    _top_rule,
    blame_text,
    campaign_refs,
    clear_text,
    headline,
    live_campaigns,
    malware_text,
    plural,
    ref_text,
    tally,
)
from .score import arithmetic
from .ui import ADVISORY, PALETTE, RAMP, UNICODE, duration, lit, registry_url

SEVERITIES = ("critical", "high", "medium", "low")
LINKABLE = {"www.npmjs.com", "pypi.org", "osv.dev"}

# The backgrounds are the only colours defined here. Everything drawn on them
# comes from PALETTE and is pushed darker or lighter until it is legible, so a
# palette change in ui.py reaches the page without anyone re-checking contrast.
THEMES = {
    "light": {"bg": "#fbfaf7", "raise": "#f3f1ec", "line": "#dedad2", "text": "#1c1a21"},
    "dark": {"bg": "#0f0e14", "raise": "#17161e", "line": "#2c2a36", "text": "#e6e4ee"},
}
TEXT = 4.5
MARK = 3.0


def _luminance(hexcode: str) -> float:
    def channel(c: int) -> float:
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hexcode[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def legible(hexcode: str, bg: str, floor: float) -> str:
    """The palette colour, moved toward black or white just far enough to
    reach `floor` against `bg`."""
    target = 0 if _luminance(bg) > 0.4 else 255
    src = [int(hexcode[i:i + 2], 16) for i in (1, 3, 5)]
    for step in range(21):
        t = step / 20
        mixed = "#" + "".join(f"{round(c + (target - c) * t):02x}" for c in src)
        if contrast(mixed, bg) >= floor:
            return mixed
    return "#000000" if target == 0 else "#ffffff"


def _tokens(theme: str) -> str:
    base = THEMES[theme]
    bg = base["bg"]
    out = [f"--{k}:{v}" for k, v in base.items()]
    for name in ("accent", "critical", "high", "medium", "low", "clean", "dim", "rule"):
        out.append(f"--{name}:{legible(PALETTE[name][0], bg, TEXT)}")
        out.append(f"--{name}-m:{legible(PALETTE[name][0], bg, MARK)}")
    out += [f"--r{i}:{legible(hexcode, bg, MARK)}" for i, (hexcode, _) in enumerate(RAMP)]
    return ";".join(out)


STYLE = """
:root{color-scheme:light dark;%(light)s}
@media (prefers-color-scheme:dark){:root{%(dark)s}}
@media print{:root{color-scheme:light;%(light)s}}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{-webkit-text-size-adjust:100%%}
body{margin:0;background:var(--bg);color:var(--text);
font:13px/1.55 ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
@media (min-width:760px){body{font-size:14px}}
.page{max-width:108ch;margin:0 auto;padding:20px 16px 40px}
@media (min-width:760px){.page{padding:36px 32px 56px}}
a{color:inherit;text-decoration:underline;text-decoration-color:var(--line);text-underline-offset:3px}
a:hover,a:focus-visible{text-decoration-color:currentColor}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
code{font:inherit}
h1,h2,h3,p,ol,ul{margin:0}
.dim{color:var(--dim)}
.accent{color:var(--accent)}
.id{color:var(--rule)}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}
.low{color:var(--low)}.clean{color:var(--clean)}
.top{display:flex;flex-direction:column;align-items:stretch;gap:14px;margin-bottom:28px}
.mark{display:block;height:30px;width:auto;align-self:flex-start}
.mark .r0{fill:var(--r0)}.mark .r1{fill:var(--r1)}.mark .r2{fill:var(--r2)}
.mark .r3{fill:var(--r3)}.mark .r4{fill:var(--r4)}
.rule-line{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 12px;min-width:0}
.rule-line .fill{flex:1;border-top:1px solid var(--line);min-width:16px;transform:translateY(-4px)}
.rule-line h1,.rule-line h2{font-size:1em;font-weight:700;color:var(--accent);white-space:nowrap}
.rule-line .sub{color:var(--dim);overflow-wrap:anywhere}
.rule-line .meta{color:var(--dim);text-align:right}
section{margin-top:34px}
.verdict{border-left:3px solid var(--sev);padding:2px 0 2px 16px}
.headline{font-size:1.32em;line-height:1.4;font-weight:700;max-width:60ch}
.headline.clean{color:var(--clean)}
.verdict .scope{color:var(--dim);margin-top:8px;max-width:80ch}
.tally{display:flex;flex-wrap:wrap;align-items:center;gap:6px 14px;margin-top:14px}
.cells{display:inline-flex;gap:2px;vertical-align:middle}
.cells i{display:block;width:7px;height:12px;background:var(--line)}
.tally .cells i{width:9px}
.cells .critical{background:var(--critical-m)}.cells .high{background:var(--high-m)}
.cells .medium{background:var(--medium-m)}.cells .low{background:var(--low-m)}
.cells .clean{background:var(--clean-m)}
.counts span+span::before{content:"\\b7";color:var(--dim);margin:0 .6em}
.exit{margin-top:8px;color:var(--dim)}
.exit b{color:var(--critical);margin-right:1ch}
.box{border:1px solid var(--critical-m);padding:12px 16px 14px;margin:0 0 18px;color:var(--critical)}
.box h2{font-size:.86em;letter-spacing:.12em;margin-bottom:4px}
.sev-critical{--sev:var(--critical-m)}.sev-high{--sev:var(--high-m)}.sev-medium{--sev:var(--medium-m)}
.sev-low{--sev:var(--low-m)}.sev-clean{--sev:var(--clean-m)}
.campaign{border-left:3px solid var(--sev);padding:2px 0 2px 16px;margin-top:18px}
.campaign h3{font-size:1em;font-weight:400}
.campaign h3 b{color:var(--accent);margin-right:1.5ch}
.scroll{overflow-x:auto;margin:14px 0 4px}
.matrix{border-collapse:collapse}
.matrix th,.matrix td{padding:1px 0;font-weight:400;text-align:center;min-width:3ch}
.matrix thead th{color:var(--dim)}
.matrix tbody th{text-align:left;padding-right:3ch;white-space:nowrap}
.matrix td.on{color:var(--sev)}
.matrix td.off{color:var(--dim)}
.links{list-style:none;padding:0;margin-top:12px;display:grid;gap:8px}
.links li{display:grid;grid-template-columns:3ch 1fr;column-gap:1.5ch}
.links .n{color:var(--accent);text-align:right}
.links b{overflow-wrap:anywhere}
.links p{grid-column:2;color:var(--dim)}
.note{margin-top:12px;max-width:80ch}
.burst{color:var(--dim);margin-top:8px}
.controls{display:flex;flex-wrap:wrap;gap:8px 10px;align-items:center;margin:14px 0 6px}
.controls label.chip{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);
padding:3px 10px;cursor:pointer;user-select:none}
.controls label.chip input{margin:0;accent-color:var(--accent)}
.controls input[type=search]{font:inherit;color:var(--text);background:var(--raise);border:1px solid var(--line);
padding:4px 10px;flex:1 1 200px;min-width:0;border-radius:0}
.pkg{border-left:3px solid var(--sev);margin-top:14px;padding:0 0 2px 16px}
.pkg>summary{list-style:none;cursor:pointer;display:flex;flex-wrap:wrap;align-items:center;gap:2px 12px;
padding:3px 0}
.pkg>summary::-webkit-details-marker{display:none}
.pkg>summary .score{font-weight:700;color:var(--sev-t);min-width:3ch;text-align:right}
.pkg>summary .eco{color:var(--dim);min-width:4ch}
.pkg>summary .name{font-weight:700;overflow-wrap:anywhere;flex:1 1 14ch;min-width:0}
.pkg>summary .was{color:var(--dim);font-weight:400}
.pkg>summary .sev{color:var(--sev-t);margin-left:auto}
@media (max-width:520px){.pkg>summary .name{order:9;flex-basis:100%%}}
.pkg>summary .chg{color:var(--accent);min-width:1ch}
.pkg>summary .chg.added{color:var(--medium)}
.pkg>summary .toggle{color:var(--dim);width:1ch}
.pkg>summary .toggle::before{content:"+"}
.pkg[open]>summary .toggle::before{content:"\\2212"}
.sev-critical{--sev-t:var(--critical)}.sev-high{--sev-t:var(--high)}.sev-medium{--sev-t:var(--medium)}
.sev-low{--sev-t:var(--low)}.sev-clean{--sev-t:var(--clean)}
.findings{list-style:none;padding:0;margin:6px 0 0}
.findings>li{margin-top:6px}
.findings .id{margin-right:1.5ch}
.ev{list-style:none;padding:0 0 0 9ch;color:var(--dim)}
.ev li{overflow-wrap:anywhere}
.ev a{color:var(--accent)}
@media (max-width:520px){.ev{padding-left:2ch}}
.math{color:var(--dim);margin-top:8px;overflow-wrap:anywhere}
.via{color:var(--dim)}
.fix{display:grid;grid-template-columns:3ch 1fr;column-gap:2ch;margin-top:2px}
.fix>span:first-child{color:var(--accent)}
.fix+.fix>span:first-child{color:var(--dim)}
.names{color:var(--dim);margin-top:6px;overflow-wrap:anywhere}
.quiet{margin-top:10px;color:var(--dim)}
footer{margin-top:44px;padding-top:14px;border-top:1px solid var(--line);color:var(--dim);
display:grid;gap:4px}
footer .warn::before{content:"! "}
@media print{
.controls{display:none!important}
body{font-size:10.5pt}
.page{max-width:none;padding:0}
.pkg,.campaign,.box{break-inside:avoid}
a{text-decoration:none}
}
"""

# Filtering and search, and nothing else. It reads only the data attributes
# the page was written with, and it is a constant: no report text is ever
# placed inside it, which is what lets its hash sit in the policy.
SCRIPT = """
(function () {
  var d = document, bar = d.getElementById("controls");
  if (!bar) return;
  var items = [].slice.call(d.querySelectorAll("[data-sev]"));
  var boxes = [].slice.call(bar.querySelectorAll("input[type=checkbox]"));
  var q = d.getElementById("q"), none = d.getElementById("none");
  bar.hidden = false;
  function apply() {
    var on = {}, t = q.value.trim().toLowerCase(), shown = 0;
    boxes.forEach(function (b) { on[b.value] = b.checked; });
    items.forEach(function (el) {
      var ok = on[el.getAttribute("data-sev")] && (!t || el.getAttribute("data-name").indexOf(t) >= 0);
      el.hidden = !ok;
      if (ok) shown++;
    });
    none.hidden = shown > 0;
  }
  q.addEventListener("input", apply);
  boxes.forEach(function (b) { b.addEventListener("change", apply); });
  addEventListener("beforeprint", function () {
    [].forEach.call(d.querySelectorAll("details"), function (x) { x.open = true; });
  });
})();
"""


def _sha(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def e(text) -> str:
    return escape(str(text), quote=True)


def safe_link(url: str, label: str) -> str:
    """A link only to an https page on a host this file already trusts.
    Anything else is printed as text, however plausible it looks."""
    parts = urlsplit(url or "")
    if parts.scheme != "https" or parts.hostname not in LINKABLE or parts.username or parts.port:
        return label
    return f'<a href="{e(url)}" rel="noreferrer">{label}</a>'


def _evidence(text: str) -> str:
    """Escaped first, then advisory ids linked. The id pattern is letters,
    digits and hyphens, so escaping cannot have changed anything it matches."""
    return ADVISORY.sub(
        lambda m: safe_link(f"https://osv.dev/vulnerability/{m.group(0)}", m.group(0)), e(text))


def _cells(filled: int, span: int, tone: str) -> str:
    on = f'<i class="{tone}"></i>' * filled
    return f'<span class="cells" aria-hidden="true">{on}{"<i></i>" * (span - filled)}</span>'


def _wordmark() -> str:
    rows = brand.mark(scale=1, face=True)
    cols = max(len(r) for r in rows)
    rects = []
    for r, line in enumerate(rows):
        start = None
        for c in range(len(line) + 1):
            on = c < len(line) and line[c] == "█"
            if on and start is None:
                start = c
            elif not on and start is not None:
                rects.append(f'<rect class="r{r}" x="{start}" y="{r}" width="{c - start}" height="1"/>')
                start = None
    return (f'<svg class="mark" viewBox="0 0 {cols} {len(rows)}" role="img" aria-label="hemlock" '
            f'xmlns="http://www.w3.org/2000/svg" shape-rendering="crispEdges">{"".join(rects)}</svg>')


def _rule_line(tag: str, title: str, sub: str, meta: str) -> str:
    return (f'<div class="rule-line"><{tag}>{e(title)}</{tag}><span class="sub">{e(sub)}</span>'
            f'<span class="fill"></span><span class="meta">{e(meta)}</span></div>')


# --------------------------------------------------------------------------
# page
# --------------------------------------------------------------------------


def as_html(report, fail_on: str = "", show_all: bool = False) -> str:
    counted = [plural(len(report.packages), "package")]
    if report.manifests:
        counted.append(plural(len(report.manifests), "manifest"))
    counted += ["online" if report.online else "offline", duration(report.elapsed)]
    subject = report.subject or _subject(report.root)

    shown = report.verdicts if show_all else report.flagged
    body = [_verdict(report, fail_on), _campaigns(report)]
    body.append(_packages(report, shown, changes=None))
    return _document(subject, _rule_line("h1", "hemlock", subject, " · ".join(counted)), body, report)


def as_html_diff(report, fail_on: str = "") -> str:
    changes = {c.package: c for c in report.changes}
    meta = [f"{len(report.changes)} changed"]
    if report.removed:
        meta.append(f"{len(report.removed)} removed")
    meta.append(f"{report.unchanged} unchanged")
    scope = f"{report.base_label} → {report.head_label}"

    body = [_verdict(report, fail_on, empty="no dependencies were added or moved" if not report.changes else "")]
    body.append(_campaigns(report))
    clean = [v for v in report.verdicts if v.score == 0]
    body.append(_packages(report, report.flagged + clean, changes=changes, removed=report.removed))
    return _document(scope, _rule_line("h1", "hemlock diff", scope, " · ".join(meta)), body, report)


def _document(subject: str, head: str, body: list[str], report) -> str:
    style = STYLE % {"light": _tokens("light"), "dark": _tokens("dark")}
    policy = (f"default-src 'none'; style-src '{_sha(style)}'; script-src '{_sha(SCRIPT)}'; "
              "img-src 'none'; font-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'")
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="color-scheme" content="light dark">',
        f"<title>hemlock · {e(subject)}</title>",
        f"<style>{style}</style>",
        "</head>",
        "<body>",
        '<div class="page">',
        f'<header class="top">{_wordmark()}{head}</header>',
        "<main>",
        *[part for part in body if part],
        "</main>",
        _footer(report),
        "</div>",
        f"<script>{SCRIPT}</script>",
        "</body>",
        "</html>",
        "",
    ])


def _verdict(report, fail_on: str, empty: str = "") -> str:
    worst = report.worst()
    out = []
    if report.malware:
        out.append(f'<div class="box" role="alert"><h2>MALWARE</h2><p>{e(malware_text(report))}</p></div>')
    if empty:
        line = empty
    else:
        line = headline(report) or "nothing flagged"
    out.append(f'<section class="verdict sev-{worst}" aria-label="verdict">')
    out.append(f'<p class="headline{" clean" if not report.flagged else ""}">{e(line)}</p>')
    if report.scope:
        out.append(f'<p class="scope">{e(report.scope)}</p>')
    if not report.flagged and not empty:
        out += [f'<p class="scope">{e(p)}</p>' for p in clear_text(report)]

    counts = report.counts()
    bar = tally(report)
    cells = "".join(f'<i class="{sev}"></i>' * n for sev, n in bar)
    used = sum(n for _, n in bar)
    rest = f'<i class="{"clean" if not used else ""}"></i>' * (18 - used)
    bits = [f"<span>{len(report.packages)} scanned</span>"]
    bits += [f'<span class="{sev}">{counts[sev]} {sev}</span>' for sev in SEVERITIES if counts[sev]]
    if report.suppressed:
        bits.append(f'<span class="dim">{report.suppressed} suppressed</span>')
    if getattr(report, "baselined", 0):
        bits.append(f'<span class="dim">{report.baselined} known</span>')
    if not sum(counts.values()):
        bits.append('<span class="clean">all clear</span>')
    out.append(f'<div class="tally"><span class="cells" aria-hidden="true">{cells}{rest}</span>'
               f'<span class="counts">{"".join(bits)}</span></div>')
    if blame := blame_text(report, fail_on):
        out.append(f'<p class="exit"><b>exit 1</b>{e(blame)}</p>')
    out.append("</section>")
    return "\n".join(out)


def _campaigns(report) -> str:
    campaigns = live_campaigns(report)
    if not campaigns:
        return ""
    total = sum(len(c.members) for c in campaigns)
    meta = f"{plural(len(campaigns), 'campaign')} · {plural(total, 'package')}"
    out = ['<section class="campaigns" aria-label="correlated packages">',
           _rule_line("h2", "correlated", "packages that arrived together", meta)]
    scores = {v.package.coord: v for v in report.verdicts}
    for camp in campaigns:
        out.append(_campaign(camp, scores))
    out.append("</section>")
    return "\n".join(out)


def _campaign(camp, scores) -> str:
    """The package by link matrix: which member shares which payload, host or
    account, one column per thing shared."""
    tone = _campaign_tone(camp, scores)
    links = camp.links[:MAX_LINK_COLUMNS]
    members = sorted(camp.members, key=lambda p: (-_member_score(p, scores), p.name))
    hidden = max(0, len(members) - MAX_CAMPAIGN_ROWS)
    members = members[:MAX_CAMPAIGN_ROWS]

    head = "".join(f'<th scope="col">{i}</th>' for i in range(1, len(links) + 1))
    rows = []
    for m in members:
        key, sev = key_of(m), _member_severity(m, scores)
        cells = "".join(
            '<td class="on" title="shares this">●</td>' if key in ln.members
            else '<td class="off" title="does not share this">·</td>' for ln in links)
        rows.append(f'<tr><th scope="row" class="{sev if sev != "clean" else "dim"}">'
                    f"{e(_member_label(m))}</th>{cells}</tr>")
    if hidden:
        rows.append(f'<tr><th scope="row" class="dim">and {hidden} more</th></tr>')

    legend = []
    for i, ln in enumerate(links, start=1):
        title = ln.display if ln.kind == "payload" else f"{ln.kind} {ln.display}"
        legend.append(f'<li><span class="n">{i}</span><b>{e(title)}</b>'
                      + (f"<p>{e(ln.detail)}</p>" if ln.detail else "") + "</li>")

    label = e(camp.label)
    return "\n".join([
        f'<article class="campaign sev-{tone}" id="{label.lower()}">',
        f"<h3><b>{label}</b>{e(_campaign_title(camp))}</h3>",
        '<div class="scroll"><table class="matrix">',
        f'<caption hidden>{label}: which package shares which link</caption>',
        f'<thead><tr><td></td>{head}</tr></thead>',
        f'<tbody>{"".join(rows)}</tbody></table></div>',
        f'<ol class="links">{"".join(legend)}</ol>',
        f'<p class="burst">{e(camp.burst)}</p>' if camp.burst else "",
        f'<p class="note">{e(_campaign_note(camp, scores))}</p>',
        "</article>",
    ])


def _packages(report, shown: list, changes: dict | None, removed: list | None = None) -> str:
    if not shown and not removed:
        return ""
    crowds = _crowds([v for v in shown if v.score])
    penned = {id(v) for group in crowds for v in group}
    refs = campaign_refs(report)
    blocks = [_package(v, report.graph, refs, changes) for v in shown if id(v) not in penned]
    blocks += [_crowd(group) for group in crowds]
    blocks += [_removed(pkg) for pkg in removed or []]

    counts = {s: sum(1 for v in shown if v.severity == s) for s in (*SEVERITIES, "clean")}
    counts["clean"] += len(removed or [])
    present = [s for s, n in counts.items() if n]
    chips = "".join(
        f'<label class="chip {s}"><input type="checkbox" value="{s}" checked> {s} {counts[s]}</label>'
        for s in present)
    label = "changes" if changes is not None else "packages"
    meta = f"{plural(len(shown) + len(removed or []), 'result')} · worst first"
    return "\n".join([
        f'<section class="packages" aria-label="{label}">',
        _rule_line("h2", label, "evidence, score and fix for each", meta),
        f'<div class="controls" id="controls" hidden>{chips}'
        '<input type="search" id="q" placeholder="search packages" aria-label="search packages"'
        ' autocomplete="off" spellcheck="false"></div>',
        '<p class="quiet" id="none" hidden>nothing matches</p>',
        *blocks,
        "</section>",
    ])


def _package(v, graph, refs: dict, changes: dict | None) -> str:
    pkg, sev = v.package, v.severity
    change = changes.get(pkg) if changes is not None else None
    if pkg.kind == "manifest":
        eco, name = "file", e(pkg.origin)
    else:
        eco = pkg.ecosystem
        label = e(f"{pkg.name} {pkg.version or pkg.spec or ''}".strip())
        name = safe_link(registry_url(pkg.ecosystem, pkg.name, pkg.version), label)
    if change is not None and getattr(change, "was", None):
        name += f' <span class="was">(was {e(change.was)})</span>'

    score = "MAL" if v.certain else str(v.score)
    word = "malware" if v.certain else sev
    marker = ""
    if changes is not None:
        kind = change.kind if change is not None else ""
        marker = f'<span class="chg {kind}">{CHANGE_MARK.get(kind, "")}</span>'
    summary = (f'<summary><span class="toggle" aria-hidden="true"></span>'
               f'{_cells(lit(v.score, 10, v.certain), 10, sev)}<span class="score">{score}</span>{marker}'
               f'<span class="eco">{e(eco)}</span><span class="name">{name}</span>'
               f'<span class="sev">{word}</span></summary>')

    body = []
    if v.findings:
        ref = refs.get(key_of(pkg))
        items = []
        for f in v.findings:
            if ref and f.rule.id in LINK_RULES:
                label = e(ref[0])
                text = e(ref_text(ref, f.rule.id)).replace(label, f'<a href="#{label.lower()}">{label}</a>', 1)
                lines = [text]
            else:
                lines = [_evidence(line) for line in f.evidence[:4]]
            ev = "".join(f"<li><code>{line}</code></li>" for line in lines)
            items.append(f'<li><span class="id">{e(f.rule.id)}</span>{e(f.rule.title)}'
                         f'<ul class="ev">{ev}</ul></li>')
        body.append(f'<ul class="findings">{"".join(items)}</ul>')
        body.append(f'<p class="math">{e(arithmetic(v, unicode=True))}</p>')
        if graph is not None and pkg.kind == "package" and (route := _route(pkg, graph, UNICODE)):
            body.append(f'<p class="via">via {e(route)}</p>')
        if remedy := next((f.rule.fix for f in v.findings if f.rule.fix), ""):
            body.append(f'<p class="fix"><span>fix</span><span>{e(remedy)}</span></p>')

    # Low findings are background and start folded. Everything else is open,
    # so printing the page or reading it without a click loses nothing.
    opened = " open" if sev not in ("low", "clean") else ""
    return (f'<details class="pkg sev-{sev}" data-sev="{sev}" data-name="{e(pkg.name.lower())}"{opened}>'
            f'{summary}{"".join(body)}</details>')


def _crowd(group: list) -> str:
    """One signature and every package carrying it, the way the terminal
    folds them. A page has room for every name, so none are held back."""
    worst = max(group, key=lambda v: v.score)
    sev, rules = worst.severity, [f.rule for f in group[0].findings]
    ids = " · ".join(r.id for r in rules)
    title = rules[0].title if len(rules) == 1 else f"{rules[0].title}, and {len(rules) - 1} more"
    names = sorted(v.package.name for v in group)
    summary = (f'<summary><span class="toggle" aria-hidden="true"></span>'
               f'{_cells(lit(worst.score), 10, sev)}<span class="score">{worst.score}</span>'
               f'<span class="eco"></span><span class="name"><span class="id">{e(ids)}</span> {e(title)}</span>'
               f'<span class="sev">{plural(len(group), "package")}</span></summary>')
    fixes = "".join(f'<p class="fix"><span>{"fix" if r is rules[0] else "and"}</span><span>{e(r.fix)}</span></p>'
                    for r in rules if r.fix)
    opened = " open" if sev != "low" and len(names) <= CROWD_NAMES else ""
    return (f'<details class="pkg sev-{sev}" data-sev="{sev}" data-name="{e(" ".join(names).lower())}"{opened}>'
            f'{summary}<p class="names">{e(", ".join(names))}</p>'
            f'<p class="math">{e(arithmetic(worst, unicode=True))}</p>{fixes}</details>')


def _removed(pkg) -> str:
    return (f'<details class="pkg sev-clean" data-sev="clean" data-name="{e(pkg.name.lower())}">'
            f'<summary><span class="toggle" aria-hidden="true"></span>{_cells(0, 10, "clean")}'
            f'<span class="score"></span><span class="chg">{CHANGE_MARK[Removal.kind]}</span>'
            f'<span class="eco">{e(pkg.ecosystem)}</span><span class="name dim">{e(" ".join(filter(None, (pkg.name, pkg.version))))}</span>'
            f'<span class="sev dim">removed</span></summary></details>')


def _footer(report) -> str:
    out = ["<footer>"]
    if top := _top_rule(report):
        out.append(f'<p><span class="accent">hemlock explain {e(top)}</span> to read why any of these rules exist</p>')
    if report.online and (report.http_calls or report.cache_hits):
        out.append(f"<p>{report.http_calls} requests, {report.cache_hits} served from cache</p>")
    out += [f'<p class="warn">{e(w)}</p>' for w in report.warnings]
    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    out.append(f"<p>hemlock {e(__version__)} · written {stamp} · {e(brand.TAGLINE)}</p>")
    out.append("</footer>")
    return "\n".join(out)
