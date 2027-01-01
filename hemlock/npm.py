"""Reading the npm side of a project.

Handles package-lock.json (all three format versions), pnpm-lock.yaml,
bun.lock, yarn.lock, and a bare package.json when there is no lockfile. Where
node_modules is present we also read the installed package.json, because that
is the only place the real install scripts live. A lockfile only tells you *that* a package has one.
"""

from __future__ import annotations

import json
import os
import re

from .model import Package, unreadable

MANIFESTS = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "bun.lock", "yarn.lock", "package.json"]

_YARN_ENTRY = re.compile(r'^"?([^"\s,]+)"?(?:,\s*"?[^"\s,]+"?)*:\s*$')
_YARN_FIELD = re.compile(r'^\s{2,}"?([\w-]+)"?\s+"?([^"\n]+?)"?\s*$')


def find_manifests(root: str) -> list[str]:
    hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in MANIFESTS:
            if name in filenames:
                hits.append(os.path.join(dirpath, name))
    return _prefer_lockfiles(hits)


_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}


def _prefer_lockfiles(paths: list[str]) -> list[str]:
    """One manifest per directory. A lockfile beats a package.json."""
    by_dir: dict[str, str] = {}
    for p in paths:
        d = os.path.dirname(p)
        current = by_dir.get(d)
        if current is None or MANIFESTS.index(os.path.basename(p)) < MANIFESTS.index(os.path.basename(current)):
            by_dir[d] = p
    members = {member for p in by_dir.values() for member in _workspace_members(p)}
    return sorted(p for d, p in by_dir.items() if not (d in members and p.endswith("package.json")))


def _workspace_members(lockfile: str) -> set[str]:
    """Directories whose package.json a workspace lockfile already resolves.

    A workspace keeps one lockfile at its root. Reading each member's
    package.json beside it reports every dependency twice, the second time as
    an unpinned range, when the lockfile sitting above it pins all of them.
    """
    base, root = os.path.basename(lockfile), os.path.dirname(lockfile)
    try:
        raw = open(lockfile, encoding="utf-8").read()
        if base == "pnpm-lock.yaml":
            paths = _pnpm_importers(raw)
        elif base == "bun.lock":
            paths = [key for key in read_bun(raw)["workspaces"] if key]
        elif base in ("package-lock.json", "npm-shrinkwrap.json"):
            paths = [key for key in json.loads(raw).get("packages", {}) if key and "node_modules/" not in key]
        else:
            return set()
    except (OSError, ValueError, AttributeError, TypeError):
        return set()
    return {os.path.normpath(os.path.join(root, path)) for path in paths if path != "."}


def parse(path: str, root: str) -> list[Package]:
    base = os.path.basename(path)
    rel = os.path.relpath(path, root)
    lockfile = base != "package.json"
    try:
        with open(path, encoding="utf-8") as fh:
            pkgs = _read(base, fh.read(), rel)
    except (OSError, ValueError, AttributeError, TypeError) as exc:
        pkgs = [unreadable("npm", rel, exc, lockfile)]

    _attach_installed(pkgs, os.path.dirname(path))
    if lockfile and not any(p.kind == "package" for p in pkgs):
        # The lockfile was chosen over the package.json beside it. With
        # nothing in it, that would hide what the project asks for.
        beside = os.path.join(os.path.dirname(path), "package.json")
        if os.path.isfile(beside):
            pkgs += parse(beside, root)
    return pkgs


def _read(base: str, raw: str, rel: str) -> list[Package]:
    if base == "yarn.lock":
        return _parse_yarn(raw, rel)
    if base == "pnpm-lock.yaml":
        return _parse_pnpm(raw, rel)
    if base == "bun.lock":
        return _parse_bun(raw, rel)
    doc = json.loads(raw)
    return _parse_package_json(doc, rel) if base == "package.json" else _parse_lockfile(doc, rel)


def _parse_lockfile(doc: dict, rel: str) -> list[Package]:
    out: list[Package] = []
    direct = set(doc.get("packages", {}).get("", {}).get("dependencies", {}))
    direct |= set(doc.get("packages", {}).get("", {}).get("devDependencies", {}))

    # v2/v3: flat map keyed by install path.
    for install_path, entry in doc.get("packages", {}).items():
        if not install_path:
            continue  # the project itself
        name = entry.get("name") or install_path.split("node_modules/")[-1]
        pkg = Package(
            ecosystem="npm",
            name=name,
            version=entry.get("version"),
            resolved=entry.get("resolved"),
            integrity=entry.get("integrity"),
            dev=bool(entry.get("dev")),
            direct=name in direct,
            origin=rel,
        )
        if entry.get("hasInstallScript"):
            pkg.meta["hasInstallScript"] = True
        if entry.get("link"):
            pkg.meta["link"] = True
        if "node_modules/" not in install_path:
            # A workspace member, keyed by its own directory rather than an
            # install path. It is part of this project, so nothing published
            # is expected to match it and HEM507 has to leave it alone.
            pkg.meta["workspace"] = True
        out.append(pkg)

    if out:
        return out

    # v1: recursive "dependencies" tree.
    def walk(deps: dict, top: bool):
        for name, entry in (deps or {}).items():
            out.append(
                Package(
                    ecosystem="npm",
                    name=name,
                    version=entry.get("version"),
                    resolved=entry.get("resolved"),
                    integrity=entry.get("integrity"),
                    dev=bool(entry.get("dev")),
                    direct=top,
                    origin=rel,
                )
            )
            walk(entry.get("dependencies"), False)

    walk(doc.get("dependencies"), True)
    return out


def _parse_package_json(doc: dict, rel: str) -> list[Package]:
    out = []
    for field, is_dev in (("dependencies", False), ("devDependencies", True), ("optionalDependencies", False)):
        for name, spec in (doc.get(field) or {}).items():
            out.append(
                Package(
                    ecosystem="npm",
                    name=name,
                    spec=str(spec),
                    version=None if _is_range(spec) else str(spec),
                    direct=True,
                    dev=is_dev,
                    origin=rel,
                )
            )
    return out


def _is_range(spec: str) -> bool:
    return bool(re.search(r"[\^~*><|\s]|latest|^\d+\.x", str(spec)))


def _parse_yarn(raw: str, rel: str) -> list[Package]:
    out: list[Package] = []
    name = spec = None
    fields: dict[str, str] = {}

    def flush():
        if name:
            out.append(
                Package(
                    ecosystem="npm",
                    name=name,
                    version=fields.get("version"),
                    spec=spec,
                    resolved=fields.get("resolved"),
                    integrity=fields.get("integrity"),
                    origin=rel,
                )
            )

    for line in raw.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        m = _YARN_ENTRY.match(line)
        if m:
            flush()
            fields = {}
            descriptor = m.group(1)
            at = descriptor.rfind("@")
            name, spec = (descriptor[:at], descriptor[at + 1:]) if at > 0 else (descriptor, None)
            continue
        f = _YARN_FIELD.match(line)
        if f and name:
            fields[f.group(1)] = f.group(2)
    flush()
    if not out and raw.strip() and "yarn lockfile" not in raw and "__metadata:" not in raw:
        raise ValueError("no yarn lockfile header and no entries")
    return out


# pnpm-lock.yaml is YAML, and the standard library has no YAML reader. The
# lockfile is machine-written in one fixed layout, though: two-space indents,
# one key per line, flow mappings only for `resolution`. Reading that layout
# line by line is enough and keeps the dependency count at zero.
_PNPM_KEY = re.compile(r"^( *)(?:'([^']+)'|\"([^\"]+)\"|([^\s:'\"][^:]*)):(?:\s+(.*))?$")
_PNPM_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")


def _pnpm_lines(raw: str):
    """Yield (indent, key, value) for every `key:` line."""
    for line in raw.splitlines():
        if m := _PNPM_KEY.match(line):
            yield len(m.group(1)), m.group(2) or m.group(3) or m.group(4), (m.group(5) or "").strip()


def _pnpm_importers(raw: str) -> list[str]:
    section, out = "", []
    for indent, key, _ in _pnpm_lines(raw):
        if indent == 0:
            section = key
        elif indent == 2 and section == "importers":
            out.append(key)
    return out


def _pnpm_coord(key: str) -> tuple[str, str | None]:
    """Split a `packages:` key into name and version across lockfile versions.

    v9 writes `name@1.2.3`, v6 `/name@1.2.3(peer@4.5.6)`, v5 `/name/1.2.3_peer`.
    """
    key = key.lstrip("/").split("(", 1)[0]
    at = key.rfind("@", 1)
    if at > 0:
        return key[:at], key[at + 1:] or None
    name, _, version = key.rpartition("/")
    return (name, version.split("_", 1)[0]) if name else (key, None)


def _parse_pnpm(raw: str, rel: str) -> list[Package]:
    if "lockfileVersion:" not in raw:
        raise ValueError("no lockfileVersion")
    out: list[Package] = []
    direct: set[str] = set()
    dev: set[str] = set()
    section = field = ""
    field_indent = -1
    pkg: Package | None = None
    in_resolution = False

    for indent, key, value in _pnpm_lines(raw):
        if indent == 0:
            section, field, pkg = key, "", None
            if key in _PNPM_DEP_FIELDS:  # a single project, before importers existed
                field, field_indent = key, 0
            continue

        if section in ("importers", *_PNPM_DEP_FIELDS):
            if key in _PNPM_DEP_FIELDS and indent == 4:
                field, field_indent = key, indent
            elif field and indent == field_indent + 2:
                direct.add(key)
                if field == "devDependencies":
                    dev.add(key)
            elif indent <= field_indent:
                field = ""
            continue

        if section != "packages":
            continue
        if indent == 2:
            name, version = _pnpm_coord(key)
            pkg = Package(ecosystem="npm", name=name, version=version, origin=rel)
            if version and _PNPM_SOURCE.match(version):
                pkg.version, pkg.resolved = None, version
            out.append(pkg)
            in_resolution = False
        elif pkg is not None and indent == 4:
            in_resolution = key == "resolution"
            if in_resolution:
                _pnpm_resolution(pkg, value)
            elif key == "requiresBuild" and value == "true":
                pkg.meta["hasInstallScript"] = True
            elif key == "dev" and value == "true":
                pkg.dev = True
        elif pkg is not None and indent == 6 and in_resolution:
            _pnpm_resolution(pkg, f"{key}: {value}")

    for pkg in out:
        pkg.direct = pkg.name in direct
        pkg.dev = pkg.dev or (pkg.name in dev)
    return out


_PNPM_SOURCE = re.compile(r"^(git\+|git:|github:|file:|link:|https?://)")
_PNPM_RESOLUTION = re.compile(r"\b(integrity|tarball|repo|commit):\s*'?([^\s,'}]+)")


def _pnpm_resolution(pkg: Package, text: str) -> None:
    found = dict(_PNPM_RESOLUTION.findall(text))
    if found.get("integrity"):
        pkg.integrity = found["integrity"]
    if found.get("tarball"):
        pkg.resolved = found["tarball"]
    elif found.get("repo"):
        pkg.resolved = f"git+{found['repo']}" if not _PNPM_SOURCE.match(found["repo"]) else found["repo"]


# bun.lock is JSON with trailing commas, and Bun accepts comments in one. A
# string is matched first so that neither is taken out of a name or a URL.
_JSONC_COMMENT = re.compile(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', re.S)
_JSONC_COMMA = re.compile(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])')
_BUN_NAME = re.compile(r"@[^/]+/[^/]+|[^/]+")
_BUN_DEP_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")
_BUN_HASH = re.compile(r"^sha\d+-.")


def read_bun(raw: str) -> dict[str, dict]:
    """The `workspaces` and well-formed `packages` of a bun.lock, or ValueError."""
    for noise in (_JSONC_COMMENT, _JSONC_COMMA):
        raw = noise.sub(lambda m: m.group(1) or "", raw)
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    tables = [doc.get(key) for key in ("workspaces", "packages")]
    workspaces, packages = (table if isinstance(table, dict) else {} for table in tables)
    return {
        "workspaces": {k: w for k, w in workspaces.items() if isinstance(w, dict)},
        "packages": {k: e for k, e in packages.items() if isinstance(e, list) and e and isinstance(e[0], str)},
    }


def bun_coord(entry: list) -> tuple[str, str]:
    """Split `name@1.2.3` or `name@github:user/repo#sha`. The name is the real
    one, where the key of an aliased entry is the alias."""
    at = entry[0].find("@", 1)
    return (entry[0][:at], entry[0][at + 1:]) if at > 0 else (entry[0], "")


def bun_dependencies(entry: list) -> set[str]:
    info = next((part for part in entry[1:] if isinstance(part, dict)), {})
    return {name for field in _BUN_DEP_FIELDS for name in info.get(field) or {}}


def bun_resolve(base: str, name: str, packages: dict) -> str | None:
    """The key `name` resolves to from `base`. Keys nest the way node_modules
    does, `debug/ms` being the copy of ms inside debug."""
    names = _BUN_NAME.findall(base)
    while True:
        key = "/".join([*names, name])
        if key in packages:
            return key
        if not names:
            return None
        names.pop()


def _parse_bun(raw: str, rel: str) -> list[Package]:
    doc = read_bun(raw)
    packages = doc["packages"]

    wanted: dict[bool, set[str | None]] = {False: set(), True: set()}
    for path, member in doc["workspaces"].items():
        base = str(member.get("name") or "") if path else ""
        for field in (*_BUN_DEP_FIELDS, "devDependencies"):
            keys = {bun_resolve(base, name, packages) for name in member.get(field) or {}}
            wanted[field == "devDependencies"] |= keys

    out: list[Package] = []
    for key, entry in packages.items():
        name, source = bun_coord(entry)
        if source.startswith(("workspace:", "root:")):
            continue  # part of this project, not something fetched
        pkg = Package(
            ecosystem="npm",
            name=name,
            integrity=entry[-1] if isinstance(entry[-1], str) and _BUN_HASH.match(entry[-1]) else None,
            direct=key in wanted[False] or key in wanted[True],
            dev=key in wanted[True] and key not in wanted[False],
            origin=rel,
            meta={"installed": _bun_installed(key, packages), "store": re.sub(r"[/\\:#?]", "+", entry[0])},
        )
        if len(entry) > 1 and isinstance(entry[1], str):
            # Only a registry package has a string here: where its tarball is,
            # left empty for the default registry.
            pkg.version, pkg.resolved = source or None, entry[1] or None
        elif source.startswith(("git+", "github:")):
            pkg.resolved, pkg.meta["vcs"] = source, True
        else:
            pkg.resolved = source if _PNPM_SOURCE.match(source) else f"file:{source}"
        if any(isinstance(part, dict) and part.get("hasInstallScript") for part in entry):
            pkg.meta["hasInstallScript"] = True
        out.append(pkg)
    return out


def _bun_installed(key: str, packages: dict) -> str:
    """Where a hoisted install puts an entry, relative to the lockfile."""
    names = _BUN_NAME.findall(key)
    parts = []
    if len(names) > 1 and names[0] in packages:
        kind, _, member = bun_coord(packages[names[0]])[1].partition(":")
        if kind == "workspace":
            parts, names = [member], names[1:]
    for name in names:
        parts += ["node_modules", *name.split("/")]
    return os.path.join(*parts)


_BUN_PEER_HASH = re.compile(r"\+[0-9a-f]{16}$")


def _bun_store(nm: str) -> dict[str, str]:
    """Bun's isolated installs keep each package under node_modules/.bun, in a
    folder named after what it resolved to, and link only direct ones above."""
    store = os.path.join(nm, ".bun")
    try:
        return {_BUN_PEER_HASH.sub("", d): os.path.join(store, d, "node_modules") for d in sorted(os.listdir(store))}
    except OSError:
        return {}


def _attach_installed(pkgs: list[Package], project_dir: str) -> None:
    """Pull real install scripts off disk when node_modules exists."""
    nm = os.path.join(project_dir, "node_modules")
    if not os.path.isdir(nm):
        return
    store = _bun_store(nm)
    for pkg in pkgs:
        pdir = os.path.join(nm, *pkg.name.split("/"))
        if "installed" in pkg.meta:
            pdir = os.path.join(project_dir, pkg.meta["installed"])
            if not os.path.isdir(pdir) and pkg.meta["store"] in store:
                pdir = os.path.join(store[pkg.meta["store"]], *pkg.name.split("/"))
        manifest = os.path.join(pdir, "package.json")
        if not os.path.isfile(manifest):
            continue
        pkg.source_dir = pdir
        try:
            doc = json.load(open(manifest, encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        pkg.scripts = {k: str(v) for k, v in (doc.get("scripts") or {}).items()}
        for key in ("repository", "homepage", "bin"):
            if doc.get(key):
                pkg.meta[key] = doc[key]
