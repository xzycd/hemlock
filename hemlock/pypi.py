"""Reading the Python side of a project.

requirements.txt, poetry.lock, uv.lock, Pipfile.lock and pyproject.toml. If a
virtualenv sits in the tree we also point each package at its installed
source so the code-shape rules have something to read, and read the .pth
files Python executes when it starts.
"""

from __future__ import annotations

import csv
import json
import os
import re
import tomllib
import urllib.parse

from .model import Package

MANIFESTS = ["poetry.lock", "uv.lock", "Pipfile.lock", "requirements.txt", "pyproject.toml"]
_SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}

_REQ = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[(?P<extras>[^\]]+)\])?"
    r"\s*(?P<spec>(?:[=<>!~^]=?|===)\s*[^;#\s]+)?"
)
_INDEX = re.compile(r"^(?:--index-url|--extra-index-url|-i)(?:\s+|=)(\S+)")


def normalize(name: str) -> str:
    """PEP 503: case-insensitive, and -, _ and . are interchangeable."""
    return re.sub(r"[-_.]+", "-", name).lower()


def find_manifests(root: str) -> list[str]:
    hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.endswith(".egg-info")]
        for name in filenames:
            if name in MANIFESTS or (name.startswith("requirements") and name.endswith(".txt")):
                hits.append(os.path.join(dirpath, name))
    return sorted(hits)


def parse(path: str, root: str) -> list[Package]:
    base = os.path.basename(path)
    rel = os.path.relpath(path, root)
    try:
        raw = open(path, encoding="utf-8").read()
    except OSError:
        return []

    if base == "poetry.lock":
        pkgs = _parse_poetry(raw, rel)
    elif base == "uv.lock":
        pkgs = _parse_uv(raw, rel)
    elif base == "Pipfile.lock":
        pkgs = _parse_pipfile(raw, rel)
    elif base == "pyproject.toml":
        pkgs = _parse_pyproject(raw, rel)
    else:
        pkgs = _parse_requirements(raw, rel)

    _attach_installed(pkgs, root)
    return pkgs


def _parse_requirements(raw: str, rel: str) -> list[Package]:
    out: list[Package] = []
    extra_indexes: list[str] = []

    for line in _logical_lines(raw):
        if match := _INDEX.match(line):
            extra_indexes.append(match.group(1))
            continue
        if line.startswith(("-r", "-c", "--requirement", "--constraint")):
            continue  # walked separately as its own manifest
        if line.startswith(("-e", "--editable")):
            out.append(Package("pypi", line.split(None, 1)[-1], spec="editable", direct=True, origin=rel,
                               meta={"vcs": True}))
            continue
        if re.match(r"^(git|hg|svn|bzr)\+|^https?://", line):
            name = _name_from_url(line)
            out.append(Package("pypi", name, spec=line, resolved=line, direct=True, origin=rel,
                               meta={"vcs": True}))
            continue

        head = line.split(";")[0].split("--hash")[0].strip()
        m = _REQ.match(head)
        if not m:
            continue
        spec = (m.group("spec") or "").replace(" ", "")
        version = spec[2:] if spec.startswith("==") else None
        pkg = Package(
            ecosystem="pypi",
            name=m.group("name"),
            version=version,
            spec=spec or None,
            direct=True,
            origin=rel,
            integrity="sha256" if "--hash" in line else None,
        )
        out.append(pkg)

    if extra_indexes:
        # A configured index is a property of the file, not of any one
        # requirement in it, so it gets reported against the file.
        out.append(
            Package("pypi", os.path.basename(rel), kind="manifest", origin=rel,
                    meta={"extra_indexes": extra_indexes})
        )
    return out


def _logical_lines(raw: str):
    buf = ""
    for line in raw.splitlines():
        line = line.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        buf += line.rstrip("\\")
        if line.endswith("\\"):
            continue
        yield buf.strip()
        buf = ""
    if buf.strip():
        yield buf.strip()


def _name_from_url(url: str) -> str:
    if "#egg=" in url:
        return urllib.parse.unquote(url.split("#egg=")[1].split("&")[0])
    tail = urllib.parse.urlsplit(url).path.rstrip("/").split("/")[-1]
    # Preserve hyphenated repository names. Splitting `my-package.git` on the
    # first hyphen used to report the dependency as just `my`.
    if ".git@" in tail:
        return urllib.parse.unquote(tail.split(".git@", 1)[0])
    if tail.endswith(".git"):
        return urllib.parse.unquote(tail[:-4])
    return re.split(r"[@.\-]", tail)[0] or tail


def _parse_poetry(raw: str, rel: str) -> list[Package]:
    try:
        doc = tomllib.loads(raw)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    for entry in doc.get("package", []):
        files = entry.get("files") or []
        out.append(
            Package(
                ecosystem="pypi",
                name=entry.get("name", ""),
                version=entry.get("version"),
                spec=f"=={entry.get('version')}",
                dev=entry.get("category") == "dev",
                integrity="sha256" if files else None,
                origin=rel,
                meta={"source": entry.get("source", {})},
            )
        )
    return out


# How uv writes a source that is this project or a member of its workspace,
# as opposed to something fetched.
_UV_LOCAL = ("editable", "virtual")
_UV_DEP_TABLES = ("optional-dependencies", "dev-dependencies")


def _parse_uv(raw: str, rel: str) -> list[Package]:
    try:
        doc = tomllib.loads(raw)
    except tomllib.TOMLDecodeError:
        return []
    entries = [e for e in doc.get("package", []) if isinstance(e, dict)]

    direct: set[str] = set()
    for entry in entries:
        if not any(k in (entry.get("source") or {}) for k in _UV_LOCAL):
            continue
        groups = [entry.get("dependencies") or []]
        for table in _UV_DEP_TABLES:
            groups.extend((entry.get(table) or {}).values())
        direct |= {normalize(dep["name"]) for group in groups for dep in group if dep.get("name")}

    out = []
    for entry in entries:
        source = entry.get("source") or {}
        if any(k in source for k in _UV_LOCAL):
            continue
        name, version = entry.get("name", ""), entry.get("version")
        pkg = Package(
            ecosystem="pypi",
            name=name,
            version=version,
            spec=f"=={version}" if version else None,
            direct=normalize(name) in direct,
            integrity="sha256" if entry.get("sdist") or entry.get("wheels") else None,
            origin=rel,
            meta={"source": source},
        )
        if vcs := source.get("git"):
            pkg.resolved, pkg.meta["vcs"] = f"git+{vcs}", True
        elif url := source.get("url"):
            pkg.resolved = url
        elif path := source.get("path") or source.get("directory"):
            pkg.resolved = f"file:{path}"
        out.append(pkg)
    return out


def _parse_pipfile(raw: str, rel: str) -> list[Package]:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return []
    out = []
    for section, is_dev in (("default", False), ("develop", True)):
        for name, entry in (doc.get(section) or {}).items():
            version = str(entry.get("version", "")).lstrip("=") or None
            out.append(
                Package(
                    ecosystem="pypi",
                    name=name,
                    version=version,
                    spec=entry.get("version"),
                    dev=is_dev,
                    direct=True,
                    integrity="sha256" if entry.get("hashes") else None,
                    origin=rel,
                )
            )
    return out


def _parse_pyproject(raw: str, rel: str) -> list[Package]:
    try:
        doc = tomllib.loads(raw)
    except tomllib.TOMLDecodeError:
        return []
    out = []

    for dep in doc.get("project", {}).get("dependencies", []) or []:
        m = _REQ.match(dep.strip())
        if m:
            spec = (m.group("spec") or "").replace(" ", "")
            out.append(Package("pypi", m.group("name"), spec=spec or None, direct=True, origin=rel,
                               version=spec[2:] if spec.startswith("==") else None))

    poetry = doc.get("tool", {}).get("poetry", {})
    for name, spec in (poetry.get("dependencies") or {}).items():
        if name.lower() == "python":
            continue
        text = spec if isinstance(spec, str) else json.dumps(spec)
        out.append(Package("pypi", name, spec=text, direct=True, origin=rel))
    return out


def _attach_installed(pkgs: list[Package], root: str) -> None:
    site = _find_site_packages(root)
    if not site:
        return
    installed = {normalize(d): d for d in os.listdir(site)}
    for pkg in pkgs:
        key = normalize(pkg.name)
        for candidate in (key, key.replace("-", "_")):
            hit = installed.get(candidate)
            if hit and os.path.isdir(os.path.join(site, hit)):
                pkg.source_dir = os.path.join(site, hit)
                break


def startup_packages(root: str) -> list[Package]:
    """The installed packages whose .pth files do more than import at startup.

    The site module executes every line of a .pth file that starts with
    `import`, each time the interpreter starts, whether or not anything
    imports the package that put it there. Each file is tied to a package
    through the dist-info RECORD that lists it, or named after itself when no
    RECORD does. The package is reported where it is installed rather than
    merged into a manifest entry, because the file belongs to the
    environment. A file whose lines only import a module is left out.
    """
    from .rules import startup_actions  # rules imports this module

    site = _find_site_packages(root)
    if not site:
        return []
    owners = _record_owners(site)
    found: dict[tuple[str, str | None], Package] = {}
    for filename in sorted(os.listdir(site)):
        if not filename.endswith(".pth") or filename.startswith("."):
            continue  # site skips hidden files itself
        lines = [line for line in _pth_imports(os.path.join(site, filename)) if startup_actions(line)]
        if not lines:
            continue
        name, version = owners.get(filename, (filename, None))
        pkg = found.setdefault((name, version), Package("pypi", name, version=version,
                                                         origin=os.path.relpath(site, root)))
        pkg.meta.setdefault("startup", []).extend((filename, line) for line in lines)
    return list(found.values())


def _pth_imports(path: str) -> list[str]:
    """The lines of a .pth file that site would execute rather than add to sys.path.

    site reads the whole file however long it is, so this does too, a line at
    a time: padding a payload with a megabyte of comments must not hide it.
    Each line is split again because site splits on every boundary
    `str.splitlines` knows, form feed included. Links are followed, as site
    follows them and as uv installs in its symlink mode.
    """
    try:
        if not os.path.isfile(path):
            return []
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            return [line for raw in fh for line in raw.splitlines() if line.startswith(("import ", "import\t"))]
    except OSError:
        return []


def _record_owners(site: str) -> dict[str, tuple[str, str | None]]:
    """Top-level .pth file name -> (distribution, version), from each RECORD."""
    owners: dict[str, tuple[str, str | None]] = {}
    for entry in os.listdir(site):
        if not entry.endswith(".dist-info"):
            continue
        name, _, version = entry[: -len(".dist-info")].partition("-")
        try:
            with open(os.path.join(site, entry, "RECORD"), encoding="utf-8", errors="replace", newline="") as fh:
                rows = list(csv.reader(fh))
        except OSError:
            continue
        for row in rows:
            if row and row[0].endswith(".pth") and "/" not in row[0]:
                owners[row[0]] = (normalize(name), version or None)
    return owners


def _find_site_packages(root: str) -> str | None:
    for venv in (".venv", "venv", "env"):
        lib = os.path.join(root, venv, "lib")
        if not os.path.isdir(lib):
            continue
        for entry in sorted(os.listdir(lib)):
            sp = os.path.join(lib, entry, "site-packages")
            if os.path.isdir(sp):
                return sp
    return None
