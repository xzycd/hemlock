"""Score a change to a dependency list rather than the whole tree.

A full scan tells you about a codebase. When you are reviewing a pull request
you want the other thing: what did this change let in? Everything already in
the lockfile was somebody else's decision, and re-reading it on every PR is
how people learn to skim the output.

So `hemlock diff` resolves both sides, keeps what is new or moved, and scores
only that.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import urllib.parse
from dataclasses import dataclass, field

from . import npm, pypi
from .model import Package
from .policy import Policy
from .rules import _is_registry_url
from .scan import Report, _dedupe, _stage, run_rules

PARSERS = {
    "package-lock.json": npm, "npm-shrinkwrap.json": npm, "pnpm-lock.yaml": npm, "bun.lock": npm,
    "yarn.lock": npm, "package.json": npm,
    "poetry.lock": pypi, "uv.lock": pypi, "Pipfile.lock": pypi, "pyproject.toml": pypi, "requirements.txt": pypi,
}


@dataclass
class Change:
    package: Package
    kind: str  # "added" | "updated"
    was: str | None = None  # the old version, or the old source when only that moved


@dataclass
class DiffReport(Report):
    changes: list[Change] = field(default_factory=list)
    removed: list[Package] = field(default_factory=list)
    base_label: str = "base"
    head_label: str = "head"

    @property
    def unchanged(self) -> int:
        return self._unchanged

    _unchanged: int = 0


def parser_for(path: str):
    name = os.path.basename(path)
    if name in PARSERS:
        return PARSERS[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return pypi
    return None


def read_manifest(path: str, root: str) -> list[Package]:
    module = parser_for(path)
    return module.parse(path, root) if module else []


def from_git(ref: str, path: str, repo_root: str) -> list[Package]:
    """Resolve a manifest as it existed at a git ref.

    The blob is written to a temporary file with its original name, because
    every parser here dispatches on the filename and `git show` gives you
    bytes with no name attached.
    """
    rel = os.path.relpath(os.path.abspath(path), repo_root)
    try:
        blob = subprocess.run(
            ["git", "-C", repo_root, "show", "--end-of-options", f"{ref}:{rel}"],
            capture_output=True, check=True, timeout=30,
        ).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return []  # the file did not exist at that ref, so everything is new

    with tempfile.TemporaryDirectory() as tmp:
        staged = os.path.join(tmp, os.path.basename(path))
        with open(staged, "wb") as fh:
            fh.write(blob)
        return read_manifest(staged, tmp)


def git_root(start: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", start, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True, timeout=10,
        )
        return out.stdout.strip() or None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return None


def resolve_ref(ref: str, repo_root: str) -> str | None:
    """Return the commit id for a revision, or None when it is not a commit.

    Resolving first keeps a misspelled `--since` from making every dependency
    look newly added. `--end-of-options` also stops a revision beginning with
    a dash from becoming a git option.
    """
    try:
        out = subprocess.run(
            ["git", "-C", repo_root, "rev-parse", "--verify", "--quiet",
             "--end-of-options", f"{ref}^{{commit}}"],
            capture_output=True, text=True, check=False, timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _by_name(packages: list[Package]) -> dict[tuple[str, str], list[Package]]:
    out: dict[tuple[str, str], list[Package]] = {}
    for pkg in _dedupe([p for p in packages if p.kind == "package"]):
        out.setdefault((pkg.ecosystem, pkg.name), []).append(pkg)
    return out


# Yarn 1 ends a registry URL with the SHA-1 of the file.
_YARN_SHA1 = re.compile(r"^https?://[^#]+#([0-9a-f]{40})$")
_COMMIT = re.compile(r"/[0-9a-f]{40}$")
_REMOTE = re.compile(r"^(?:git\+|git:|ssh:|github:|https?:)")


def _at(pkg: Package) -> str:
    return pkg.version or pkg.spec or ""


def _hashes(pkg: Package) -> set[str]:
    found = set((pkg.integrity or "").split())
    if m := _YARN_SHA1.match(pkg.resolved or ""):
        found.add(f"yarn-{m.group(1)}")
    return found


def _index(pkg: Package) -> str:
    """The Python index an entry names, or nothing when it is PyPI itself."""
    source = pkg.meta.get("source") or {}
    url = str(source.get("url") or source.get("registry") or "")
    return "" if urllib.parse.urlsplit(url).hostname == "pypi.org" else url


def _on_registry(pkg: Package) -> bool:
    # Some lockfiles leave the URL out when it is the default registry's.
    return not pkg.resolved or _is_registry_url(pkg.resolved)


def _place(pkg: Package) -> str:
    """Where an entry is fetched from, without the commit, the protocol or the
    user name, all of which move for honest reasons."""
    url = _COMMIT.sub("", re.sub(r"[?#].*$", "", pkg.resolved or ""))
    if _on_registry(pkg):
        plain = "http:" if url.startswith("http:") else ""  # HEM403 is about exactly that
        return plain + urllib.parse.urlsplit(url).path
    return re.sub(r"^[a-z+]+://(?:[^/@]*@)?", "", url)


def _moved(was: Package, now: Package) -> tuple[str, str] | None:
    """What one version used to resolve to and what it resolves to now, when
    those differ.

    A published version does not change, so an entry that keeps its version
    and points at another file is the edit a reviewer most needs to see.
    """
    if _on_registry(was) and _on_registry(now):
        same = not was.resolved or not now.resolved or _place(was) == _place(now)
    else:
        same = was.resolved == now.resolved
    if not same:
        return was.resolved or "the default registry", now.resolved or "the default registry"
    if _index(was) != _index(now):
        return _index(was) or "PyPI", _index(now) or "PyPI"
    # Later wheels add hashes to a release. Nothing honest takes one away, and
    # an npm version is one file, so there a second hash is a replacement too.
    old, new = _hashes(was), _hashes(now)
    if old - new or _swapped(was, now):
        gone, came = min(old - new or old), min(new - old, default="")
        return f"{gone[:20]}…", f"{came[:20]}…" if came else "without it"
    return None


def _swapped(was: Package, now: Package) -> bool:
    """Whether the same version could now install something else."""
    if not now.version:
        return False
    left = (not _on_registry(now) and bool(_REMOTE.match(now.resolved or "")) and _place(was) != _place(now)) or (
        bool(_index(now)) and _index(was) != _index(now))
    old, new = _hashes(was), _hashes(now)
    shared = {_algorithm(h) for h in old} & {_algorithm(h) for h in new}
    if not shared:
        return left
    gone, came = ({h for h in a - b if _algorithm(h) in shared} for a, b in ((old, new), (new, old)))
    return bool(came) and (bool(gone) or left or now.ecosystem == "npm")


def _algorithm(digest: str) -> str:
    return re.split("[-:]", digest, maxsplit=1)[0]


def compare(base: list[Package], head: list[Package]) -> tuple[list[Change], list[Package], int]:
    """A lockfile can hold several versions of one package, so each version is
    matched with itself first and only what is left over can be an update."""
    before = _by_name(base)
    changes, removed, unchanged = [], [], 0

    for key, now in _by_name(head).items():
        olds = before.pop(key, [])
        kept = {_at(p) for p in now}
        stale = list({_at(p): p for p in olds if _at(p) not in kept}.values())
        replaced: dict[str, Package | None] = {}
        for pkg in now:
            same = [old for old in olds if _at(old) == _at(pkg)]
            if same:
                moves = [_moved(old, pkg) for old in same]
                if not all(moves):
                    unchanged += 1
                    continue
                if all(_swapped(old, pkg) for old in same):
                    pkg.meta["swapped"] = moves[0]
                changes.append(Change(pkg, "updated", moves[0][0]))
                continue
            if _at(pkg) not in replaced:
                major = _at(pkg).split(".")[0]
                old = min(stale, key=lambda p: _at(p).split(".")[0] != major, default=None)
                replaced[_at(pkg)] = old
                if old:
                    stale.remove(old)
            old = replaced[_at(pkg)]
            changes.append(Change(pkg, "updated", _at(old)) if old else Change(pkg, "added"))
        removed += stale

    return changes, [*removed, *(p for olds in before.values() for p in olds)], unchanged


def run(base: list[Package], head: list[Package], policy: Policy, root: str,
        online: bool = False, progress=None, labels: tuple[str, str] = ("base", "head")) -> DiffReport:
    changes, removed, unchanged = compare(base, head)
    subjects = [c.package for c in changes]

    report = DiffReport(root=root, packages=subjects, online=online,
                        changes=changes, removed=removed,
                        base_label=labels[0], head_label=labels[1])
    report._unchanged = unchanged

    if online and subjects:
        from .http import Http
        from .intel import Osv
        from .registry import Registry

        http = Http()
        Osv(http).enrich(subjects, progress=_stage(progress, "checking osv.dev"))
        Registry(http).enrich(subjects, progress=_stage(progress, "querying registries"))
        report.http_calls, report.cache_hits = http.calls, http.hits
        if http.failures:
            report.warnings.append(f"{len(http.failures)} lookups failed, so some online rules were skipped")

    run_rules(report, policy, online, subjects)
    return report
