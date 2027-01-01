"""The checks.

Each rule gets one package and yields evidence. Yielding nothing means the
rule did not fire. Weights live in the decorator so that tuning the scoring
never means touching detection logic.

A note on weights. Very few of these are damning alone. Plenty of honest
packages run install scripts, and plenty of good libraries have one
maintainer. The weights are calibrated so that a single signal reads as
"worth a glance" and three signals from different angles read as "stop the
build". See score.py for how that stacking works.
"""

from __future__ import annotations

import base64
import binascii
import math
import os
import re
import unicodedata
import urllib.parse
from datetime import UTC, datetime, timedelta
from functools import lru_cache

from .campaign import key_of
from .data import AFFIXES, CREDENTIAL_PATHS, HOMOGLYPHS, POPULAR, established, established_scopes
from .fingerprint import _REGEX_OK_AFTER, _skip_regex, _skip_string, _to_eol
from .model import RULES, Context, Package, rule
from .provenance import describe
from .pypi import normalize

# --------------------------------------------------------------------------
# naming
# --------------------------------------------------------------------------


def edit_distance(a: str, b: str, cutoff: int = 3) -> int:
    """Damerau-Levenshtein, abandoned early once it passes the cutoff."""
    if abs(len(a) - len(b)) > cutoff:
        return cutoff + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        low = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            best = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                best = min(best, prev2[j - 2] + cost)  # transposition
            cur[j] = best
            # Tracking the row minimum here rather than scanning the finished
            # row is worth doing: this loop runs tens of millions of times on
            # a large lockfile.
            if best < low:
                low = best
        if low > cutoff:
            return cutoff + 1
        prev2, prev = prev, cur
    return prev[-1]


def _bare(name: str) -> str:
    """Strip the npm scope so '@acme/react' compares against 'react'."""
    return name.split("/")[-1] if name.startswith("@") else name


def _plain(pkg: Package) -> str:
    name = _bare(pkg.name).lower()
    return normalize(name) if pkg.ecosystem == "pypi" else name


def _established(pkg: Package, plain: str) -> bool:
    """Whether the registry's own download figures already vouch for the name.

    A scoped package is vouched for by its scope. `@clerk/nextjs` is published
    by the owner of `@clerk`, who also publishes packages in wide use, so
    nobody else could have chosen the name. `@someone/node` has no such
    owner and gets compared as the bare `node` it presents.
    """
    if pkg.name.startswith("@"):
        return pkg.name.lower().split("/")[0] in established_scopes(pkg.ecosystem)
    return plain in established(pkg.ecosystem)


# Corpus bucketed by name length, each entry carrying its set of characters.
# Built once per ecosystem, on first use.
_BUCKETS: dict[str, dict[int, list[tuple[str, frozenset]]]] = {}

NEAR = 2  # how many edits still counts as a near miss
LONG = 8  # and how long both names must be before the second edit does


def _buckets(ecosystem: str) -> dict[int, list[tuple[str, frozenset]]]:
    if ecosystem not in _BUCKETS:
        by_length: dict[int, list[tuple[str, frozenset]]] = {}
        for target in POPULAR.get(ecosystem, frozenset()):
            by_length.setdefault(len(target), []).append((target, frozenset(target)))
        _BUCKETS[ecosystem] = by_length
    return _BUCKETS[ecosystem]


@lru_cache(maxsize=8192)
def nearest(name: str, ecosystem: str) -> tuple[int, str] | None:
    """The closest popular name within two edits, or nothing.

    Comparing every name against the whole corpus was 93% of the runtime on a
    fifty thousand package lockfile, so two prefilters run first. Both are
    sound rather than heuristic: strings within two edits differ in length by
    at most two, and differ in at most two distinct characters, because each
    character present in one and missing from the other costs an edit of its
    own. What survives both goes to the dynamic programming.

    Ties break on the lower distance and then on the name, so the same
    lockfile always reports the same neighbour.
    """
    chars = frozenset(name)
    by_length = _buckets(ecosystem)
    best: tuple[int, str] | None = None
    for length in range(len(name) - NEAR, len(name) + NEAR + 1):
        for target, target_chars in by_length.get(length, ()):
            if len(chars - target_chars) > NEAR:
                continue
            d = edit_distance(name, target, cutoff=NEAR)
            if d and d <= _reach(name, target) and (best is None or (d, target) < best):
                best = (d, target)
    return best


def _reach(name: str, target: str) -> int:
    """How many edits still read as a slip rather than as a different word.

    Two edits in a four letter name rewrite half of it: `ccxt` is that far
    from `next`. A second edit only counts once both names are long enough
    that the rest of them still match.
    """
    return NEAR if min(len(name), len(target)) >= LONG else 1


@rule(
    "HEM101",
    title="Name is a near-miss of a popular package",
    category="naming",
    weight=30,
    explain="""
    The package name is one or two keystrokes away from something with
    millions of downloads. Typosquatting works because installs are typed by
    hand and read by nobody: `pip install requsts` fails silently upward into
    a working environment, and the tarball that lands runs with your
    permissions.

    The real cases are unremarkable to look at. `colourama` shipped a
    clipboard-watching crypto stealer to people reaching for `colorama`.
    `crossenv` on npm collected environment variables from anyone who missed
    the hyphen in `cross-env`.

    Check the name character by character against what you meant to install.
    If it is a transitive dependency, find out which of your direct
    dependencies asked for it. Legitimate packages rarely depend on
    near-misses of their own neighbours.
    """,
)
def near_miss(pkg: Package, ctx: Context):
    name = _plain(pkg)
    if _established(pkg, name) or len(name) < 4:
        return
    if hit := nearest(name, pkg.ecosystem):
        d, target = hit
        yield f'{d} edit{"s" if d > 1 else ""} away from "{target}"'


@rule(
    "HEM102",
    title="Popular name plus a plausible-looking affix",
    category="naming",
    weight=22,
    explain="""
    The name is a well-known package with a word bolted on that suggests an
    official variant: a `-js` suffix, a `python-` prefix, a `-sdk` tail. No
    typo is required. The victim reads the name, decides it is the Node build
    or the Python binding, and installs it.

    `python3-dateutil` sat on PyPI impersonating `python-dateutil` and pulled
    in a second squatted package that shipped a credential stealer. The name
    was not a mistake by anyone. It was a guess about what people would
    assume existed.

    Confirm the package against the project's own documentation or its
    repository, not against the registry search results.
    """,
)
def affix_impersonation(pkg: Package, ctx: Context):
    name = _plain(pkg)
    if _established(pkg, name):
        return
    if hit := wearing_affix(name, pkg.ecosystem):
        stripped, affix = hit
        yield f'"{stripped}" with "{affix}" attached'


# The four ways an affix can be worn, compiled once per ecosystem instead of
# per package. Rebuilding them inside the rule cost two and a half million
# regex cache lookups on a fifty thousand package lockfile.
_AFFIX_FORMS: dict[str, list[tuple[str, tuple]]] = {}


def _affix_forms(ecosystem: str) -> list[tuple[str, tuple]]:
    if ecosystem not in _AFFIX_FORMS:
        _AFFIX_FORMS[ecosystem] = [
            (affix, (re.compile(rf"^{affix}[-_.]"), re.compile(rf"[-_.]{affix}$"),
                     re.compile(rf"^{affix}"), re.compile(rf"{affix}$")))
            for affix in AFFIXES.get(ecosystem, [])
        ]
    return _AFFIX_FORMS[ecosystem]


@lru_cache(maxsize=8192)
def wearing_affix(name: str, ecosystem: str) -> tuple[str, str] | None:
    """A popular name with something bolted on, or nothing."""
    corpus = POPULAR.get(ecosystem, frozenset())
    for affix, forms in _affix_forms(ecosystem):
        for form in forms:
            stripped = form.sub("", name, count=1)
            if stripped != name and stripped in corpus and len(stripped) >= 4:
                return stripped, affix
    return None


@rule(
    "HEM103",
    title="Name contains a look-alike character",
    category="naming",
    weight=55,
    explain="""
    The name carries a character that is not the ASCII letter it renders as: a
    Cyrillic letter where you read an `a`, an en dash where you read a hyphen.
    Two names that are visually identical are two different packages to the
    registry, and only one of them is the one you audited.

    PyPI's `jeIlyfish` used a capital I in place of the two l's in
    `jellyfish` and ran for a year. That one was pure ASCII; with Unicode
    there is no rendering difference at all to catch.

    Nothing legitimate needs this. Treat it as intentional.
    """,
)
def homoglyph_name(pkg: Package, ctx: Context):
    for ch in pkg.name:
        if ch in HOMOGLYPHS:
            try:
                label = unicodedata.name(ch)
            except ValueError:
                label = f"U+{ord(ch):04X}"
            yield f'"{ch}" ({label}) reads as "{HOMOGLYPHS[ch]}"'
        elif ord(ch) > 127:
            yield f"non-ASCII character U+{ord(ch):04X}"


@rule(
    "HEM104",
    title="Unscoped copy of a scoped package name",
    category="naming",
    weight=28,
    explain="""
    An npm scope is an ownership boundary: only the owner of `@types` can
    publish under `@types`. The bare registry namespace has no such boundary,
    so `types-node` is available to anyone, and it looks close enough to
    `@types/node` to survive a code review.

    This is the same shape as dependency confusion, where a public package
    is published under the name of one of your internal private ones and the
    resolver picks the public copy because its version number is higher. Alex
    Birsan used exactly that to reach build systems at dozens of large
    companies in 2021.

    If you meant the scoped package, the `@` is not optional.
    """,
)
def scope_drop(pkg: Package, ctx: Context):
    if pkg.ecosystem != "npm" or pkg.name.startswith("@") or _established(pkg, _plain(pkg)):
        return
    # Only a scoped package people actually install is worth imitating, and
    # `babel-plugin-*` predates `@babel` by years: a prefix alone says nothing.
    known = established("npm")
    for i, ch in enumerate(pkg.name):
        if ch in "-_." and (scoped := f"@{pkg.name[:i]}/{pkg.name[i + 1:]}") in known:
            yield f'resembles the scoped package "{scoped}"'
            return


# --------------------------------------------------------------------------
# install-time execution
# --------------------------------------------------------------------------

HOOK_KEYS = ("preinstall", "install", "postinstall")
# `prepare` is a build step. npm runs it for the project being worked on and
# for a dependency fetched from git, never for a tarball from the registry,
# where it has already run on the publisher's machine.
GIT_HOOK_KEYS = (*HOOK_KEYS, "prepare")

_FETCH_RUN = re.compile(
    r"(curl|wget|Invoke-WebRequest|iwr)\b[^\n|;]{0,200}[|;]\s*(sudo\s+)?(ba|z|d|)?sh\b"
    r"|(curl|wget)\b[^\n]{0,200}-o\s*\S+[^\n]{0,80};\s*(chmod|\./|sh\s)"
    r"|node\s+-e\s+[\"'].{0,40}(http|require\()"
    r"|python3?\s+-c\s+[\"'].{0,40}(urllib|requests|socket)",
    re.I,
)

_DECODE_EXEC = re.compile(
    r"(base64\s+(-d|--decode)|atob\s*\(|Buffer\.from\([^)]*base64|"
    r"b64decode|codecs\.decode|fromCharCode)"
    r"[\s\S]{0,300}?(eval|exec|Function\s*\(|child_process|spawn|subprocess|os\.system)"
    r"|(eval|exec)[\s\S]{0,80}(atob|base64|b64decode|fromCharCode)",
    re.I,
)


def install_hooks(pkg: Package) -> dict[str, str]:
    keys = GIT_HOOK_KEYS if _off_registry(pkg) else HOOK_KEYS
    return {k: v for k, v in (pkg.scripts or {}).items() if k in keys}


@rule(
    "HEM201",
    title="Runs a script at install time",
    category="install",
    weight=18,
    background=True,
    explain="""
    The package executes a command when it is installed, before any of your
    code imports it and before any test runs. `npm ci` in CI is enough to
    trigger it.

    On its own this is ordinary. Native modules compile, CLIs link binaries,
    and thousands of honest packages do this every day. It matters because it
    is the delivery mechanism every npm worm has used: Shai-Hulud propagated
    entirely through `postinstall`, harvesting cloud credentials and GitHub
    tokens and then republishing itself into whatever other packages the
    stolen account could reach.

    Low weight by design. Look at it when something else about the package is
    already odd. If you want the blanket fix, `npm ci --ignore-scripts` turns
    the whole class off, and you can allow the handful you actually need.
    """,
)
def install_hook(pkg: Package, ctx: Context):
    hooks = install_hooks(pkg)
    if hooks:
        yield ", ".join(f"{k}: {_clip(v)}" for k, v in hooks.items())
    elif pkg.meta.get("hasInstallScript"):
        yield "lockfile records an install script (node_modules not present to read it)"


@rule(
    "HEM202",
    title="Install script downloads and executes",
    category="install",
    weight=45,
    explain="""
    An install hook pulls something off the network and runs it. Whatever you
    reviewed in the published tarball is now irrelevant, because the code that
    actually executes lives on a server the author controls and can change
    after the fact, including after a security audit, and including
    selectively based on who is asking.

    Build tooling does sometimes fetch prebuilt binaries this way. The
    difference is that legitimate cases fetch a versioned, checksummed
    artifact from a host tied to the project. Fetch-and-pipe-to-shell is not
    that.

    Read the URL. If you cannot tell what it serves, do not install the
    package.
    """,
)
def hook_fetches_and_runs(pkg: Package, ctx: Context):
    for name, body in install_hooks(pkg).items():
        if _FETCH_RUN.search(body):
            yield f"{name}: {_clip(body)}"


@rule(
    "HEM203",
    title="Install script decodes an encoded payload",
    category="install",
    weight=40,
    explain="""
    The hook decodes a blob and hands the result to an interpreter. The blob
    is the actual program; the visible script is a loader. This exists to beat
    anyone reading the package with their eyes and anyone grepping it for
    strings.

    There is no benign version of this. A build step that needs to run a
    program ships the program.
    """,
)
def hook_decodes_payload(pkg: Package, ctx: Context):
    for name, body in install_hooks(pkg).items():
        if _DECODE_EXEC.search(body):
            yield f"{name}: {_clip(body)}"


@rule(
    "HEM204",
    title="Install script touches credentials",
    category="install",
    weight=50,
    explain="""
    The hook references a path or variable that holds secrets: SSH keys, AWS
    credentials, an npm token, a `.env` file, the macOS keychain. A package
    being installed has no reason to know these exist.

    This is the payload half of most registry attacks rather than the delivery
    half. The `ctx` package on PyPI, and a forged copy of the `phpass` PHP
    library, both did nothing but read environment variables and post
    everything that looked like an AWS key to a remote endpoint. Shai-Hulud
    went after `GITHUB_TOKEN` and cloud credentials for the same reason:
    stolen tokens let it publish, and publishing let it spread.

    If this fired on something you already installed, the credentials it can
    reach should be considered exposed. Rotate first, investigate after.
    """,
)
def hook_reads_credentials(pkg: Package, ctx: Context):
    for name, body in install_hooks(pkg).items():
        hits = [p for p in CREDENTIAL_PATHS if p.lower() in body.lower()]
        if hits:
            yield f"{name} references {', '.join(sorted(set(hits))[:4])}"


@rule(
    "HEM205",
    title="Runs code at every Python start",
    category="install",
    weight=60,
    explain="""
    A `.pth` file in the project's virtual environment does more than import
    a module. Python's `site` module reads every `.pth` file in site-packages
    when the interpreter starts and executes each line that begins with
    `import`. Nothing has to import the package that shipped the file, so it
    runs in every Python process that uses the environment, your tests and
    your build tools included.

    Honest packages use this too. setuptools installs a shim for distutils,
    editable installs add a path or an import finder, and coverage can start
    itself inside subprocesses. Those lines import a module and call it. This
    finding is for a line that decodes data, builds code and executes it,
    starts a process or opens a connection before your program has begun.

    On 24 March 2026 litellm 1.82.8 was uploaded to PyPI with a publishing
    token stolen through a compromised CI dependency. It carried
    `litellm_init.pth`, a single line that started a second interpreter on a
    base64 payload which collected SSH keys, cloud credentials and tokens and
    sent them away. Because it was a `.pth` file, every Python process using
    that environment ran it, whether or not it imported litellm
    (PYSEC-2026-2).

    Delete the file and remove the package that installed it, then treat
    every credential the environment could reach as exposed.
    """,
)
def startup_hook(pkg: Package, ctx: Context):
    for filename, line in pkg.meta.get("startup", []):
        actions = startup_actions(line)
        if actions:
            said = ", ".join(actions[:-1]) + (" and " if len(actions) > 1 else "") + actions[-1]
            yield f"{filename} {said} at startup: {_clip(line, 70)}"


_STARTUP_ACTIONS = (
    ("decodes data", re.compile(r"b64decode|\bbase64\.|codecs\.decode|zlib\.decompress|marshal\.loads"
                                r"|\.fromhex\(|\\x[0-9a-fA-F]{2}")),
    ("starts a process", re.compile(r"\bsubprocess\.\w+\(|\bPopen\(|\bos\.(?:system|popen|exec\w*|spawn\w*)\(")),
    ("opens a connection", re.compile(r"\burlopen\(|\burllib\.request|\bsocket\.\w+\(|\bhttp\.client"
                                      r"|\brequests\.\w+\(|\bhttps?://")),
)
_BUILT_CODE = re.compile(r"\b(?:exec|eval)\s*\(|(?<![.\w])compile\s*\(")


def startup_actions(line: str) -> list[str]:
    """What a `.pth` line does beyond importing a module and calling into it.

    Calls are matched in the raw line on purpose, string contents included:
    the usual payload is a second interpreter handed code as a string.
    """
    actions = [label for label, pattern in _STARTUP_ACTIONS if pattern.search(line)]
    code = _code_view(line, js=False)
    for call in _BUILT_CODE.finditer(code):
        args = _arguments(code, call.end())
        if args is None or not _CONSTANT_ARGS.fullmatch(args):
            actions.insert(0, "builds code and executes it")
            break
    return actions


def _clip(text: str, width: int = 88) -> str:
    """Evidence is data. It goes into JSON, SARIF and CI logs as well as onto
    a terminal, so the marker is three dots rather than a typographic ellipsis
    that some consumer downstream will have to cope with."""
    text = " ".join(text.split())
    if len(text) <= width:
        return text
    cut = text[: width - 3]
    # Prefer a word boundary, but not if that throws most of the line away.
    space = cut.rfind(" ")
    return (cut[:space] if space > width * 0.6 else cut) + "..."


# --------------------------------------------------------------------------
# code shape
# --------------------------------------------------------------------------

_CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".py"}
_MAX_FILES = 40
_MAX_BYTES = 2_000_000


def _source_files(pkg: Package):
    if not pkg.source_dir:
        return
    seen = 0
    for dirpath, dirnames, filenames in os.walk(pkg.source_dir):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", "test", "tests", "__pycache__"}]
        for fn in filenames:
            # A declaration file describes types and never runs.
            if os.path.splitext(fn)[1] not in _CODE_EXT or fn.endswith(".d.ts"):
                continue
            path = os.path.join(dirpath, fn)
            try:
                # A package can contain a symlink to anywhere on the machine.
                # Reading through it adds no evidence about the package bytes
                # and can make a scan open unrelated local files.
                if os.path.islink(path):
                    continue
                if os.path.getsize(path) > _MAX_BYTES:
                    continue
                yield path, open(path, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            seen += 1
            if seen >= _MAX_FILES:
                return


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@rule(
    "HEM301",
    title="Source looks deliberately unreadable",
    category="code",
    weight=35,
    explain="""
    A file in this package spells out ordinary text in hex escapes, carries
    the marks an obfuscator leaves behind (numbered `_0x` names, `!![]` for
    true, lookups by hex index), or holds high-entropy data, whole or cut into
    many strings, that is not a WebAssembly module. None of that comes out
    of a minifier. A bundle shortens names rather than numbering them, a data
    table is long without being hidden, and a Unicode table escapes characters
    that have no plain form. Writing `require` as `\\x72\\x65...` has no
    purpose except to keep it from being read.

    Obfuscation in a dependency is worth a question regardless of intent,
    because it means nobody downstream is reviewing that code, including the
    people who would otherwise have caught a change to it. The compromised
    `chalk` and `debug` releases carried a bundled crypto-address swapper that
    nobody spotted until it was already installed billions of times a week.

    Compare against the package's repository. If the published artifact
    contains code that the repository does not, that gap is the finding.
    """,
)
def obfuscated_source(pkg: Package, ctx: Context):
    for path, text in _source_files(pkg):
        rel = os.path.relpath(path, pkg.source_dir)
        if evidence := _unreadable(rel, text):
            yield f"{rel}: {evidence}"


_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})")
_OBFUSCATOR_MARK = re.compile(r"\b_0x[0-9a-f]{4,}\b|!!\[\]")
_HEX_LOOKUP = re.compile(r"\b[A-Za-z_$][\w$]{0,3}\(-?0x[0-9a-f]+[,)]")
_BLOB = re.compile(r"['\"][A-Za-z0-9+/=_-]{500,}['\"]")
_FRAGMENT = re.compile(r"(?<=['\"])(?=[^'\"]*[A-Z])(?=[^'\"]*[a-z])(?=[^'\"]*[0-9])[A-Za-z0-9+/]{8,499}={0,2}(?=['\"])")


def _unreadable(rel: str, text: str) -> str:
    """Why a file reads as hidden rather than merely compact, or nothing.

    Measured across seventy thousand installed files, no bundle, minified
    build or lookup table spelled out more than a hundred printable characters
    in escapes, carried ten obfuscator marks or made thirty lookups by hex
    index, so those hold wherever a file sits.
    """
    spelled = sum(1 for m in _ESCAPE.finditer(text) if 0x20 <= int(m.group(m.lastindex), 16) < 0x7F)
    if spelled > 200 and spelled * 4 > len(text) * 0.15:
        return f"{spelled} escapes spelling out printable text"

    if (marks := len(_OBFUSCATOR_MARK.findall(text))) >= 10:
        return f"{marks} obfuscator marks such as _0x names"
    if (lookups := len(_HEX_LOOKUP.findall(text))) >= 30:
        return f"{lookups} string lookups by hex index"

    # Bundlers inline workers and data as base64, so a blob in build output
    # proves nothing.
    if any(part in ("dist", "build", "bundle", "umd", "esm") for part in rel.split(os.sep)):
        return ""
    if rel.endswith((".min.js", ".min.ts")):
        return ""
    for blob in _BLOB.findall(text):
        if entropy(blob) > 4.5 and not _webassembly(blob[1:-1]):
            return f"{len(blob)}-char blob, entropy {entropy(blob):.1f}"

    fragments = _FRAGMENT.findall(text)
    joined = "".join(fragments)
    if len(fragments) >= 20 and len(joined) >= 500 and len(joined) * 10 > len(text) and entropy(joined) > 4.5:
        return f"{len(joined)} characters of encoded data cut into {len(fragments)} strings"
    return ""


_URL_SAFE = str.maketrans("-_", "+/")


def _webassembly(blob: str) -> bool:
    """Whether a base64 string is a WebAssembly module from end to end.

    Parsers ship as embedded modules often enough to need the exemption. The
    sections have to add up to exactly the length of the data, because the
    first bytes alone are something any payload can be given. Archives get no
    exemption: what they carry is as hidden as any other blob.
    """
    try:
        data = base64.b64decode(blob.translate(_URL_SAFE) + "=" * (-len(blob) % 4))
    except (binascii.Error, ValueError):
        return False
    if not data.startswith(b"\x00asm\x01\x00\x00\x00"):
        return False
    at = 8
    while at < len(data):
        if data[at] > 13:
            return False
        at, size, shift = at + 1, 0, 0
        while True:
            if at >= len(data) or shift > 28:
                return False
            byte = data[at]
            size |= (byte & 0x7F) << shift
            at, shift = at + 1, shift + 7
            if byte < 0x80:
                break
        at += size
    return at == len(data) and at > 8


@rule(
    "HEM302",
    title="Builds code at runtime",
    category="code",
    weight=25,
    background=True,
    explain="""
    The package assembles a string and executes it: `eval`, `new Function`,
    `exec` on something constructed rather than literal. Static analysis stops
    at that boundary, which is exactly why it is there when it is malicious.

    There are real uses: template engines, serializers, a few polyfills. Those
    tend to be the package's whole reason for existing, and it will be obvious
    from the name. A logging helper that evaluates strings is not that.
    """,
)
def dynamic_eval(pkg: Package, ctx: Context):
    for path, text in _source_files(pkg):
        # Almost no file has two candidates, and reading past strings and
        # comments is the slow part, so only those that do get the second look.
        if len(_RUNTIME_CODE.findall(text)) < 2:
            continue
        code = _code_view(text, js=not path.endswith(".py"))
        sites = [m for m in _RUNTIME_CODE.finditer(code) if not _fixed_code(code, m)]
        if len(sites) >= 2:
            yield f"{os.path.relpath(path, pkg.source_dir)}: {len(sites)} dynamic-execution sites"


_RUNTIME_CODE = re.compile(
    r"\beval\s*\(|\bnew\s+Function\s*\(|"
    r"\bexec\s*\(\s*(?:[A-Za-z_]\w*\s*[+%]|f['\"])|\b__import__\s*\("
)
_CONSTANT_ARGS = re.compile(r"\s*(?:(?:\"\"|''|``)\s*(?:,\s*)?)*")
# `eval(`import(${path})`)` keeps a real dynamic import away from a compiler
# that would rewrite it into `require`. It loads a module from disk, the same
# as `require(path)`, and builds nothing else.
_MODULE_LOAD = re.compile(r"\s*`import\(\$\{[^`]*\}\)`\s*")
_LITERAL_START = re.compile(r"[\"'`/#]")
# A literal program is fixed, which is not the same as harmless. One that
# reaches for a process, the network or a second decoder still counts.
_LIVE_LITERAL = re.compile(
    r"child_process|\bexec(?:File)?(?:Sync)?\s*\(|\bspawn|https?:|\bfetch\s*\(|XMLHttpRequest|WebSocket"
    r"|require\s*\(\s*\\?['\"`](?:node:)?(?:https?|net|tls|dns|dgram|vm)\b"
    r"|\batob\b|Buffer\.from|b64decode|\beval\s*\(|\b(?:subprocess|urllib|socket)\.|import\s+(?:subprocess|urllib|socket)\b|os\.system"
    r"|\\x[0-9a-fA-F]{2}|\\u00"
)


def _fixed_code(code: str, site: re.Match) -> bool:
    """Whether an eval or Function call can only ever run one program."""
    if not site.group(0).startswith(("eval", "new")):
        return False
    args = _arguments(code, site.end())
    return args is not None and bool(_CONSTANT_ARGS.fullmatch(args) or _MODULE_LOAD.fullmatch(args))


def _arguments(code: str, start: int) -> str | None:
    """The argument text of a call whose opening bracket ends at `start`."""
    depth, end = 0, start
    while end < len(code) and end - start < 500:
        if code[end] in "([{":
            depth += 1
        elif code[end] in ")]}":
            if depth == 0:
                return code[start:end]
            depth -= 1
        end += 1
    return None


def _code_view(text: str, js: bool) -> str:
    """The source with comments dropped and plain string literals emptied.

    A literal that would do harm if it were run is left as `"!"`, so a caller
    asking whether an argument is fixed can tell the two apart.

    Code quoted in a string is not code this file runs, and a call written in
    a comment is not a call. A literal with interpolation keeps its text,
    because the interpolated part is code. The lexing is fingerprint.py's, so
    the two readings of a file cannot disagree about where a string ends.
    """
    out, i, n = [], 0, len(text)
    while m := _LITERAL_START.search(text, i):
        j = m.start()
        out.append(text[i:j])
        ch = text[j]
        if js and text.startswith("//", j) or not js and ch == "#":
            out.append("\n")
            i = _to_eol(text, j)
        elif js and text.startswith("/*", j):
            close = text.find("*/", j + 2)
            out.append(" ")
            i = n if close < 0 else close + 2
        elif ch == "/" or ch == "#" or ch == "`" and not js:
            if js and ch == "/" and _token_before(text, j) in _REGEX_OK_AFTER and (k := _skip_regex(text, j)) > j:
                out.append('""')
                i = k
            else:
                out.append(ch)
                i = j + 1
        else:
            k = _skip_string(text, j, js)
            literal = text[j:k]
            if js and ch != "`" and "\n" in literal:
                # A quote with no partner on its line is not a string in
                # JavaScript, and reading it as one would hide everything up to
                # the next stray quote.
                out.append(ch)
                i = j + 1
                continue
            prefix = text[max(0, j - 2):j].lower()
            interpolated = "${" in literal if js else "f" in prefix and prefix[-1:].isalpha()
            out.append(literal if interpolated else f"{ch}!{ch}" if _LIVE_LITERAL.search(literal) else ch * 2)
            i = k
    out.append(text[i:])
    return "".join(out)


def _token_before(text: str, j: int) -> str:
    """The last significant token before `j`, as the regex-or-division rule needs it."""
    k = j - 1
    while k >= 0 and text[k] in " \t\r\n":
        k -= 1
    if k < 0:
        return ""
    end = k + 1
    while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
        k -= 1
    return text[k + 1:end] if k + 1 < end else text[end - 1]


# --------------------------------------------------------------------------
# pinning and integrity
# --------------------------------------------------------------------------


@rule(
    "HEM401",
    title="Version is not pinned",
    category="lockfile",
    weight=12,
    background=True,
    explain="""
    The requirement accepts versions that do not exist yet. `*`, `latest` and
    an open-ended range all mean the same thing operationally: whatever the
    author publishes next is what you will install, without review.

    Every account-takeover attack depends on this. When `chalk` was hijacked,
    the malicious release was a patch bump, so it reached everyone whose range
    allowed patch updates, which is nearly everyone, within minutes.

    Commit a lockfile and install from it. Pinning in the manifest alone is
    not enough, because it says nothing about transitive dependencies.
    """,
)
def floating_version(pkg: Package, ctx: Context):
    spec = (pkg.spec or "").strip()
    if not spec or pkg.version:
        return
    if spec in ("*", "", "latest", "x") or spec.startswith(("^", "~", ">", "*")):
        yield f'"{pkg.name}" requested as "{spec or "*"}"'


@rule(
    "HEM402",
    title="Lockfile entry has no integrity hash",
    category="lockfile",
    weight=20,
    explain="""
    The lockfile pins a version but records no hash for it. The version number
    then only identifies which artifact to ask for, not which artifact you
    agreed to. If the registry serves different bytes tomorrow, nothing
    notices.

    npm writes an `integrity` field automatically, and pip will enforce hashes
    if you give it any (`--require-hashes`). An entry missing one is usually a
    hand-edit or a package installed from somewhere that does not provide one.
    """,
)
def missing_integrity(pkg: Package, ctx: Context):
    if pkg.version and not pkg.integrity and not pkg.meta.get("link") and pkg.origin.endswith(
        ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "bun.lock", "uv.lock", "Pipfile.lock")
    ):
        yield f"{pkg.coord} pinned without a hash"


@rule(
    "HEM403",
    title="Resolved over plain HTTP",
    category="lockfile",
    weight=30,
    explain="""
    The artifact is fetched over HTTP. Anyone on the path between the build
    machine and the registry can replace it, and on a shared or cloud network
    that is not a hypothetical.

    No major registry needs this any more. An `http://` URL in a modern
    lockfile is either a mirror that was configured badly or a line somebody
    edited by hand.
    """,
)
def insecure_transport(pkg: Package, ctx: Context):
    if pkg.resolved and pkg.resolved.startswith("http://"):
        yield pkg.resolved


_OFF_REGISTRY = re.compile(r"^(git\+|git:|file:|link:|https?://)")
# registry.yarnpkg.com is a DNS alias of the npm registry, and Yarn 1 writes it.
_REGISTRY_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com", "files.pythonhosted.org"})


def _is_registry_url(src: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(src)
        return (
            parsed.scheme in {"http", "https"}
            and parsed.hostname in _REGISTRY_HOSTS
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


def _off_registry(pkg: Package) -> str:
    """Where a package came from, when that is not the registry.

    Two rules need this answered the same way: one reports the source, and one
    has to stay quiet about a name the registry was never going to hold.
    """
    src = str(pkg.resolved or pkg.spec or "")
    if _is_registry_url(src):
        return ""
    return src if (pkg.meta.get("vcs") or _OFF_REGISTRY.match(src)) else ""


@rule(
    "HEM404",
    title="Installed from outside the registry",
    category="lockfile",
    weight=22,
    explain="""
    The dependency comes from a git URL, a tarball URL or a local path rather
    than the registry. That source has no publishing history, no maintainer
    record and no signature, so most of the checks in this tool have nothing
    to work with.

    A git dependency pinned to a branch is the sharpest version of this: the
    contents change whenever someone pushes, and your lockfile still looks
    unchanged. Pin to a commit SHA if you must depend on one.
    """,
)
def off_registry_source(pkg: Package, ctx: Context):
    if source := _off_registry(pkg):
        yield _clip(source, 100)


@rule(
    "HEM405",
    title="An additional package index is configured",
    category="lockfile",
    weight=25,
    explain="""
    The requirements file adds an index beyond the default. With
    `--extra-index-url`, pip queries both and takes the highest version it
    finds. It does not prefer your private one. Anyone who learns the name of
    an internal package can publish a copy to PyPI with a huge version number
    and win the resolution.

    That is dependency confusion, and it is a configuration bug rather than a
    compromise: use `--index-url` to replace the default outright, and mirror
    what you need through your own index.
    """,
)
def alternate_index(pkg: Package, ctx: Context):
    for url in pkg.meta.get("extra_indexes", []):
        if "pypi.org" not in url:
            yield f"resolves against {url} as well as PyPI"


@rule(
    "HEM406",
    title="Lockfile could not be read",
    category="lockfile",
    weight=60,
    explain="""
    The file is where a lockfile belongs, but it does not parse. Nothing in it
    was checked, so a report with no other findings says nothing about what
    this project installs.

    The usual cause is a merge conflict left in the file or a write that was
    cut short. Some package managers ignore a lockfile they cannot read and
    resolve every range again, which installs versions nobody has reviewed.
    Where a package.json sits beside it, the names there were checked instead,
    without the versions or anything they pull in.
    """,
)
def unreadable_lockfile(pkg: Package, ctx: Context):
    if pkg.meta.get("lockfile"):
        yield f"{pkg.name} does not parse: {_clip(pkg.meta['unreadable'], 100)}"


@rule(
    "HEM407",
    title="Same version, different contents",
    category="lockfile",
    weight=60,
    explain="""
    The version did not change but the file behind it did: the hash was
    replaced, or the entry now points somewhere else with no hash to show it
    is the same file. A published version never changes, so an honest update
    always moves the version number.

    This is how a lockfile gets poisoned in a pull request. The diff is
    thousands of generated lines, the version still reads as the one you
    reviewed, and the next install fetches something else. Moving to a mirror
    does not trigger this as long as the hashes stay the same.

    Only `hemlock diff` can see it, because it takes both sides to compare.
    """,
)
def replaced_contents(pkg: Package, ctx: Context):
    if swapped := pkg.meta.get("swapped"):
        was, now = swapped
        yield f"{pkg.coord} was {_clip(was, 100)} and is now {_clip(now, 100)}"


# --------------------------------------------------------------------------
# registry trust (requires --online)
# --------------------------------------------------------------------------


@rule(
    "HEM501",
    title="This version was published very recently",
    category="registry",
    weight=25,
    online=True,
    explain="""
    A brand-new release of an established package, before anyone has had time
    to look at it. This is the shape of a hijack: the account is stolen, a
    patch version goes out, and the window between publication and discovery
    is where all the damage happens. For `chalk` and `debug` that window was
    about two hours, and two billion weekly downloads flowed through it.

    Freshness is not suspicious by itself, because packages get released. It is
    useful as a filter. Combined with a changed publisher or a new install
    script, it is the single most actionable signal here.

    Adjust the window with `--fresh-days`. A cooldown period on your
    dependency updates costs very little and closes most of this.
    """,
)
def fresh_release(pkg: Package, ctx: Context):
    published = pkg.meta.get("published_at")
    if not published:
        return
    age = datetime.now(UTC) - published
    if age < timedelta(days=ctx.fresh_days):
        hours = int(age.total_seconds() // 3600)
        when = f"{hours} hours ago" if hours < 48 else f"{age.days} days ago"
        # A bare name on the command line carries no version of its own, and
        # this read "None published 3 hours ago". The registry says which
        # version it answered with; `pkg.version` stays whatever the manifest
        # pinned, because `floating_version` reads it to mean exactly that.
        which = pkg.version or pkg.meta.get("resolved_version")
        yield f"{which} published {when}" if which else f"published {when}"


@rule(
    "HEM502",
    title="Published by a different account than usual",
    category="registry",
    weight=45,
    online=True,
    explain="""
    npm records which account uploaded each individual version. This version
    came from an account that did not publish the ones before it.

    Sometimes that is a new co-maintainer or a release bot. Sometimes it is
    the entire attack: the `event-stream` backdoor arrived when the original
    author handed the package to a volunteer who had asked politely for it,
    and who then added a dependency that stole Bitcoin wallets. The takeover
    of `ua-parser-js` looked the same from the registry's side.

    The question this raises is answerable in about a minute. Does the new
    publisher appear in the project's repository? Did a maintainer announce
    the handover? If the answer to both is no, do not install it.
    """,
)
def publisher_change(pkg: Package, ctx: Context):
    current = pkg.meta.get("publisher")
    history = pkg.meta.get("prior_publishers") or []
    if not current or not history or current in history:
        return
    others = ", ".join(history[:3]) + (f" and {len(history) - 3} others" if len(history) > 3 else "")
    yield f'published by "{current}", who had not published this package before; earlier releases by {others}'


@rule(
    "HEM503",
    title="Deprecated or withdrawn",
    category="registry",
    weight=25,
    online=True,
    explain="""
    The maintainers or the registry have pulled this version back. Sometimes
    the deprecation message is where a compromise gets announced, so read it
    rather than just noting it.

    A yanked version still sitting in your lockfile means your installs are
    pinned to something its own authors have retracted.
    """,
)
def deprecated_or_yanked(pkg: Package, ctx: Context):
    if pkg.meta.get("deprecated"):
        yield f"deprecated: {_clip(str(pkg.meta['deprecated']))}"
    if pkg.meta.get("yanked"):
        yield f"yanked: {_clip(str(pkg.meta.get('yanked_reason') or 'no reason given'))}"


@rule(
    "HEM504",
    title="Almost nobody installs this",
    category="registry",
    weight=20,
    online=True,
    explain="""
    Very low download numbers. Harmless for a niche library, and meaningful
    the moment it lines up with a name that resembles something popular: a
    typosquat's downloads come from mistakes, so they stay low while the
    package it imitates has millions.

    Worth a second look when the package arrived as a transitive dependency
    you did not choose.
    """,
)
def low_reach(pkg: Package, ctx: Context):
    downloads = pkg.meta.get("downloads")
    if downloads is not None and downloads < 500:
        yield f"{downloads} downloads in the last week"


@rule(
    "HEM505",
    title="No source repository",
    category="registry",
    weight=15,
    online=True,
    explain="""
    The package does not say where its source lives, so there is nothing to
    compare the published artifact against. You cannot review what you cannot
    find, and you cannot tell whether the tarball matches the code.

    Attackers omit this because a repository invites inspection and because
    maintaining a convincing fake one is work.
    """,
)
def repo_missing(pkg: Package, ctx: Context):
    if pkg.meta.get("repo_missing"):
        yield "no repository URL in registry metadata"


@rule(
    "HEM506",
    title="Release size jumped sharply",
    category="registry",
    weight=25,
    online=True,
    explain="""
    This version is several times larger than the one before it. Packages
    grow, but a utility library that triples in size in a patch release has
    gained something, and it is worth knowing what.

    Bundled payloads are heavier than the code they hide in, and the size
    delta shows up in registry metadata before anyone has unpacked the
    tarball.
    """,
)
def size_jump(pkg: Package, ctx: Context):
    now, before = pkg.meta.get("unpacked_size"), pkg.meta.get("prior_unpacked_size")
    if now and before and before > 20_000 and now > before * 3:
        yield f"{_kb(before)} -> {_kb(now)} since the previous release"


def _kb(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / 1048576:.1f} MB"


@rule(
    "HEM507",
    title="The registry has no package by this name",
    category="registry",
    weight=35,
    online=True,
    explain="""
    The registry answered that it holds nothing under this name. That is not
    a clean result, and it is not something you can install either.

    There are two readings and they want different answers. The first is a
    typo. The spelling is the whole finding, and correcting it ends the
    matter. What you should not do is leave the misspelling sitting in a
    manifest for later: names people get wrong are the names that get
    claimed, and whoever claims one inherits every install that repeats the
    mistake.

    The second reading is dependency confusion. An internal package name is
    absent from the public registry only until somebody else publishes it,
    and a resolver asked for a name that then exists in two places usually
    takes the higher version number rather than the closer index. Alex Birsan
    collected internal names from leaked manifests and public JavaScript in
    2021, published packages under those names, and had code executing inside
    Apple, Microsoft, PayPal and more than thirty other companies. Every one
    of those names looked exactly like this the day before he took it.

    Which reading applies is a question about the name, not about the
    registry. Keep an internal name behind a single index you control, or
    register it in public yourself so that nobody else can.
    """,
)
def not_published(pkg: Package, ctx: Context):
    if not pkg.meta.get("unpublished"):
        return
    # A workspace member, an editable checkout or a git dependency was never
    # going to be on the registry, so its absence there is not a signal.
    # HEM404 already reports where those actually come from.
    if any(pkg.meta.get(k) for k in ("workspace", "link", "vcs")) or _off_registry(pkg):
        return
    yield f"{'npm' if pkg.ecosystem == 'npm' else 'PyPI'} has no package under this name"


# --------------------------------------------------------------------------
# build provenance (requires --online)
# --------------------------------------------------------------------------

# Both registries supported attested publishing well before this date, so a
# release made after it had the option available and did not take it. Older
# releases predate the tooling and are not judged for it.
PROVENANCE_EXPECTED_FROM = datetime(2025, 1, 1, tzinfo=UTC)


@rule(
    "HEM601",
    title="Published without build provenance",
    category="provenance",
    weight=20,
    background=True,
    online=True,
    explain="""
    The registry holds no attestation tying this release to a repository, a
    workflow and a commit. Somebody uploaded a file, and there is no way to
    check that the file matches any source you can read.

    This mattered less when the alternative did not exist. It does now. npm
    began revoking classic publish tokens in December 2025 and finished in
    early 2026, which leaves trusted publishing as the ordinary path, and
    trusted publishing emits provenance automatically. PyPI has carried PEP
    740 attestations since late 2024. A release made after either of those
    landed, with no provenance attached, was published some other way.

    Ordinary reasons exist: an older project, a maintainer releasing from a
    laptop, a registry mirror. Low weight for exactly that reason. What it
    removes is your ability to answer the next question, which is whether the
    tarball matches the tag.
    """,
)
def no_provenance(pkg: Package, ctx: Context):
    if pkg.meta.get("provenance"):
        return
    published = pkg.meta.get("published_at")
    if published and published >= PROVENANCE_EXPECTED_FROM:
        yield f"published {published:%Y-%m-%d} with no attestation on the registry"


@rule(
    "HEM602",
    title="Provenance points at a different repository",
    category="provenance",
    weight=55,
    online=True,
    explain="""
    The package tells you its source lives in one repository. The signed
    attestation says the artifact was built from another. One of those is
    wrong, and the attestation is the one backed by a signature.

    This is the shape of an attack that survives review. You are sent to a
    clean repository, you read clean code, and you install a build made
    somewhere else. Before attestations existed there was no way to notice;
    the published tarball and the tagged source were simply two things nobody
    compared.

    Forks and release automation in a separate repository produce this
    legitimately, so check before you panic. What you want to confirm is that
    the repository named in the attestation is one the maintainers control
    and have said they build from.
    """,
)
def provenance_mismatch(pkg: Package, ctx: Context):
    prov = pkg.meta.get("provenance") or {}
    built = prov.get("repository")
    declared = pkg.meta.get("declared_repo")
    if built and declared and built != declared:
        yield f"declared {declared}, but built from {describe(prov)}"


# --------------------------------------------------------------------------
# public intelligence (requires --online)
# --------------------------------------------------------------------------


@rule(
    "HEM701",
    title="This exact version is reported as malware",
    category="intel",
    weight=100,
    online=True,
    certain=True,
    explain="""
    osv.dev carries a record naming this version as malicious. That is not an
    inference drawn from the signals in this tool; somebody analysed the
    package, wrote it up, and published the finding to a database that npm,
    PyPI and every scanner downstream reads.

    Because it is a report rather than a judgement, it does not get scored
    against anything else. The verdict is 100 and the other rules stop
    mattering.

    The feed is large. An OSV mirror pulled in May 2026 held roughly 226,000
    malicious-package records across npm and PyPI, which is what a registry
    under sustained automated attack looks like. hemlock skips any record OSV
    has withdrawn, because in May 2026 OSV pulled 157 malware reports that an
    automated classifier had raised against trusted packages, and tools that
    had already ingested them kept failing builds over nothing.

    If this fired on something installed: remove it, then rotate every
    credential the install had reach over. Look up the record id on osv.dev
    for what the payload actually did.
    """,
)
def known_malware(pkg: Package, ctx: Context):
    for report in pkg.meta.get("malware", []):
        aliases = f" ({', '.join(report['aliases'][:2])})" if report.get("aliases") else ""
        yield f"{report['id']}{aliases}: {_clip(report['summary'], 70)}"


@rule(
    "HEM702",
    title="Published advisory against this version",
    category="intel",
    weight=30,
    online=True,
    explain="""
    An advisory covers the exact version installed, from osv.dev, which
    aggregates GitHub Security Advisories, PyPA, and the ecosystem databases
    into one place.

    This is the one check here that overlaps with a conventional
    vulnerability scanner, and it is included because a single batched
    request covers the whole dependency list for free. Known vulnerabilities
    are the easy half of the problem; everything else in this tool exists for
    the packages no advisory has caught up with yet.

    Look the ids up at osv.dev/vulnerability/<id>.
    """,
)
def known_advisory(pkg: Package, ctx: Context):
    advisories = pkg.meta.get("advisories") or []
    if not advisories:
        return
    shown = ", ".join(advisories[:4])
    more = f" and {len(advisories) - 4} more" if len(advisories) > 4 else ""
    yield f"{len(advisories)} advisor{'y' if len(advisories) == 1 else 'ies'}: {shown}{more}"


# --------------------------------------------------------------------------
# correlated activity
#
# These three are the only rules that are not about a package. They are about
# the relationship between packages, which `campaign.py` works out once for
# the whole set before any rule runs; what is left here is the reporting.
#
# Putting them in the registry rather than in a separate reporting path is the
# point. A correlated finding gets a weight, an id, an explanation, a remedy,
# a SARIF entry and a suppression the same way HEM101 does, and because
# "campaign" is a category, the existing rule that agreement across categories
# counts for more does the escalation with no new arithmetic. Six packages
# that each looked like a medium on their own are each a critical the moment
# it is clear they are one push.
# --------------------------------------------------------------------------


def _campaign_of(pkg: Package, ctx: Context):
    from .campaign import for_package
    return for_package(getattr(ctx, "campaigns", None) or [], pkg)


def _others(camp, pkg: Package, limit: int = 4) -> str:
    names = sorted({m.name for m in camp.members if m.name != pkg.name})
    if not names:
        return ""
    shown = ", ".join(names[:limit])
    return shown + (f" and {len(names) - limit} more" if len(names) > limit else "")


@rule(
    "HEM801",
    title="Shares an install payload with other packages",
    category="campaign",
    weight=55,
    explain="""
    The code this package would execute during installation also appears,
    structurally unchanged, in at least one other package in this tree. The
    comparison is made after identifiers, string contents and numbers have
    been stripped out, so renaming every variable, re-minifying the file or
    changing the address it reports to does not break the match.

    One package with a hard-to-read install script is a question. The same
    install script in several packages at once is not a coincidence and is
    not a shared library either, because a shared library is a dependency
    rather than a copy. It is the shape of a token compromise: whoever holds
    the publishing credentials writes the same payload into everything those
    credentials can reach. Shai-Hulud did this to hundreds of npm packages
    with one `bundle.js`, and every one of those packages, read on its own,
    was an unremarkable postinstall.

    Packages that share an owner are not compared against each other, so a
    monorepo shipping one helper across its own scope does not appear here.

    Treat this as one incident rather than as several findings. The packages
    named below arrived together and should be removed together.
    """,
)
def campaign_payload(pkg: Package, ctx: Context):
    camp = _campaign_of(pkg, ctx)
    if not camp:
        return
    for link in camp.links_of("payload"):
        if key_of(pkg) not in link.members:
            continue
        yield f"{link.display}: {link.detail}"
        if others := _others(camp, pkg):
            yield f"also in {others}"
        if camp.burst:
            yield camp.burst


@rule(
    "HEM802",
    title="Shares an install-time endpoint with others",
    category="campaign",
    weight=45,
    explain="""
    Several packages in this tree contact the same address from code that
    runs at install time, and it is not an address packages ordinarily
    contact. Registries, language runtimes, the large CDNs and the package's
    own declared repository are all excluded before anything is compared.

    Exfiltration needs somewhere to send to, and that somewhere is the one
    part of a campaign the attacker cannot vary freely: a payload can be
    reshaped per package, but the collection point is shared by construction.
    The npm worm of 2025 sent everything it harvested to a single webhook
    endpoint, which is why the endpoint is what defenders published first.

    This finding names the host. Look it up before doing anything else. If it
    resolves to something you do not recognize and cannot attribute to the
    packages involved, treat the credentials reachable from any machine that
    ran these installs as already gone.
    """,
)
def campaign_endpoint(pkg: Package, ctx: Context):
    camp = _campaign_of(pkg, ctx)
    if not camp:
        return
    for link in camp.links_of("endpoint"):
        if key_of(pkg) not in link.members:
            continue
        yield f"{link.display}: {link.detail}"
        if others := _others(camp, pkg):
            yield f"also reached by {others}"


@rule(
    "HEM803",
    title="One new account behind several packages",
    category="campaign",
    weight=35,
    online=True,
    explain="""
    One account published the version in use here and the versions in use for
    other packages in this tree, and for every one of them it is an account
    that had not published that package before.

    Each of those on its own is HEM502, which is often innocent: maintainers
    change, projects get handed on, release bots get introduced. Several at
    once is a different claim. A person joining four unrelated projects in the
    same window is unusual; a stolen token being spent across everything it
    can reach looks exactly like this, and it is the first thing visible from
    outside before any payload is found.

    Packages under one owner count once, so an organization adding a release
    bot across its own scope does not raise this.

    Check whether the account appears in the repositories of the projects it
    has just published. One answer covers all of them.
    """,
)
def campaign_publisher(pkg: Package, ctx: Context):
    camp = _campaign_of(pkg, ctx)
    if not camp:
        return
    for link in camp.links_of("publisher"):
        if key_of(pkg) not in link.members:
            continue
        yield f'"{link.display}" {link.detail}'
        if others := _others(camp, pkg):
            yield f"also published {others}"
        if camp.burst:
            yield camp.burst


# --------------------------------------------------------------------------
# what to do about it
# --------------------------------------------------------------------------

# One line per rule, imperative, no hedging. These are kept together rather
# than spread through the decorators so the set can be read at once: a report
# where every third entry says "investigate further" is a report nobody acts
# on, and that only shows up when you see them side by side.


REMEDIES = {
    "HEM101": "Compare the name against what you meant to install, then find out which dependency asked for it.",
    "HEM102": "Confirm the package against the project's own documentation, not against registry search results.",
    "HEM103": "Nothing legitimate needs a look-alike character. Remove it.",
    "HEM104": "If you meant the scoped package, the @scope is not optional.",
    "HEM201": "Install with scripts off unless this package needs them: npm ci --ignore-scripts",
    "HEM202": "Read the URL it fetches. If you cannot tell what it serves, do not install this.",
    "HEM203": "There is no benign version of this. Remove it.",
    "HEM204": "Treat every credential it could reach as exposed. Rotate first, investigate after.",
    "HEM205": "Delete the .pth file and the package that installed it, then rotate what the environment could reach.",
    "HEM301": "Compare the published artifact against the package's own repository.",
    "HEM302": "Check whether building code at runtime is what this package is for. Usually it is not.",
    "HEM401": "Pin the version and commit a lockfile.",
    "HEM402": "Regenerate the lockfile so the entry carries a hash.",
    "HEM403": "Point the resolver at an https registry.",
    "HEM404": "Pin to a commit rather than a branch, or move the dependency to the registry.",
    "HEM405": "Replace the default index with --index-url rather than adding one with --extra-index-url.",
    "HEM406": "Resolve the conflict or regenerate the lockfile, then scan again.",
    "HEM407": "Restore the old entry and do not install until you know who changed it and why.",
    "HEM501": "Let the release age, or read the diff before taking it.",
    "HEM502": "Check whether the new publisher appears in the project's repository or release notes.",
    "HEM503": "Read the deprecation message, then move to whatever it points at.",
    "HEM504": "Find out which dependency asked for this before trusting it.",
    "HEM505": "Prefer a package whose source you can read.",
    "HEM506": "Find out what the extra weight is before installing it.",
    "HEM507": "Check the spelling first. If the name is one of your own, claim it in public or point the "
              "resolver at a single index you control.",
    "HEM601": "Nothing to fix directly. It costs you the ability to check the tarball against the tag.",
    "HEM602": "Confirm the maintainers control the repository the attestation names.",
    "HEM701": "Remove it, then rotate every credential the install could reach.",
    "HEM702": "Upgrade past the affected range. Every id above resolves at osv.dev.",
    "HEM801": "Remove every package named here in one go, then rotate anything an install could reach.",
    "HEM802": "Resolve the host. If you cannot account for it, treat the credentials as gone and rotate now.",
    "HEM803": "Ask whether that account belongs to these projects. One answer settles every package it touched.",
}

for _rule_id, _remedy in REMEDIES.items():
    RULES[_rule_id].fix = _remedy
