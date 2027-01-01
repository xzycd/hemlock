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
import subprocess
import tempfile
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


def _at(pkg: Package) -> str:
    return pkg.version or pkg.spec or ""


def _moved(was: Package, now: Package) -> str:
    """What one version used to resolve to, when that is no longer true.

    A published version does not change, so an entry that keeps its version
    and points at another file is the edit a reviewer most needs to see.
    """
    old, new = was.resolved or "", now.resolved or ""
    # Some lockfiles leave the URL out when it is the default registry's.
    if old != new and not ((not old and _is_registry_url(new)) or (not new and _is_registry_url(old))):
        return old or "the default registry"
    index, now_index = was.meta.get("source") or {}, now.meta.get("source") or {}
    if index != now_index:
        return str(index.get("url") or index.get("registry") or "the default index")
    # Later wheels add hashes to a release. Nothing honest takes one away.
    gone = set((was.integrity or "").split()) - set((now.integrity or "").split())
    return f"{min(gone)[:20]}…" if gone else ""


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
            same = [_moved(old, pkg) for old in olds if _at(old) == _at(pkg)]
            if same:
                if all(same):
                    changes.append(Change(pkg, "updated", same[0]))
                else:
                    unchanged += 1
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
