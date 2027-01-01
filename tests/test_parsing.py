import json
import os

import pytest

from hemlock import cli, npm, pypi, scan
from hemlock.policy import Policy


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def by_name(packages):
    return {p.name: p for p in packages}


def test_lockfile_v3(tmp_path):
    path = write(tmp_path, "package-lock.json", json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "4.18.2"}},
            "node_modules/express": {"version": "4.18.2", "integrity": "sha512-x",
                                     "resolved": "https://registry.npmjs.org/express/-/express-4.18.2.tgz"},
            "node_modules/nan": {"version": "2.17.0", "hasInstallScript": True, "dev": True},
        },
    }))
    pkgs = by_name(npm.parse(path, str(tmp_path)))
    assert pkgs["express"].version == "4.18.2"
    assert pkgs["express"].direct is True
    assert pkgs["nan"].direct is False
    assert pkgs["nan"].dev is True
    assert pkgs["nan"].meta["hasInstallScript"] is True


def test_lockfile_v1_walks_the_nested_tree(tmp_path):
    path = write(tmp_path, "package-lock.json", json.dumps({
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "integrity": "sha1-x",
                  "dependencies": {"b": {"version": "2.0.0"}}},
        },
    }))
    pkgs = by_name(npm.parse(path, str(tmp_path)))
    assert pkgs["a"].direct is True
    assert pkgs["b"].version == "2.0.0"
    assert pkgs["b"].direct is False


def test_yarn_lock(tmp_path):
    path = write(tmp_path, "yarn.lock", '''
# yarn lockfile v1

"@babel/core@^7.0.0":
  version "7.22.5"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.22.5.tgz"
  integrity sha512-abc

lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"
''')
    pkgs = by_name(npm.parse(path, str(tmp_path)))
    assert pkgs["@babel/core"].version == "7.22.5"
    assert pkgs["@babel/core"].integrity == "sha512-abc"
    assert pkgs["lodash"].version == "4.17.21"


def test_package_json_marks_floating_ranges(tmp_path):
    path = write(tmp_path, "package.json", json.dumps({
        "dependencies": {"react": "^18.0.0", "pinned": "1.2.3"},
        "devDependencies": {"jest": "*"},
    }))
    pkgs = by_name(npm.parse(path, str(tmp_path)))
    assert pkgs["react"].version is None and pkgs["react"].spec == "^18.0.0"
    assert pkgs["pinned"].version == "1.2.3"
    assert pkgs["jest"].dev is True


def test_requirements(tmp_path):
    path = write(tmp_path, "requirements.txt", '''
# a comment
--extra-index-url https://internal.example.invalid/simple
requests==2.31.0
flask>=2.0
django[argon2]==4.2.1
urllib3
git+https://github.com/example/thing.git#egg=thing
''')
    parsed = pypi.parse(path, str(tmp_path))
    pkgs = by_name(parsed)
    assert pkgs["requests"].version == "2.31.0"
    assert pkgs["flask"].version is None and pkgs["flask"].spec == ">=2.0"
    assert pkgs["django"].version == "4.2.1"
    assert pkgs["urllib3"].spec is None
    assert pkgs["thing"].meta["vcs"] is True
    # the extra index is reported against the file, not against each package
    manifest = [p for p in parsed if p.kind == "manifest"]
    assert len(manifest) == 1
    assert manifest[0].meta["extra_indexes"] == ["https://internal.example.invalid/simple"]
    assert all(p.kind == "package" for p in parsed if p.name != "requirements.txt")


def test_requirements_accept_equals_options_and_keep_vcs_names(tmp_path):
    path = write(tmp_path, "requirements.txt", """
--extra-index-url=https://internal.example.invalid/simple
git+https://github.com/example/my-package.git@v1.2.3
""")
    parsed = pypi.parse(path, str(tmp_path))
    package = next(pkg for pkg in parsed if pkg.kind == "package")
    manifest = next(pkg for pkg in parsed if pkg.kind == "manifest")
    assert package.name == "my-package"
    assert manifest.meta["extra_indexes"] == ["https://internal.example.invalid/simple"]


def test_requirements_hashes_count_as_integrity(tmp_path):
    path = write(tmp_path, "requirements.txt",
                 "requests==2.31.0 --hash=sha256:aaaa\nflask==3.0.0\n")
    pkgs = by_name(pypi.parse(path, str(tmp_path)))
    assert pkgs["requests"].integrity == "sha256:aaaa"
    assert pkgs["flask"].integrity is None


def test_poetry_lock(tmp_path):
    path = write(tmp_path, "poetry.lock", '''
[[package]]
name = "requests"
version = "2.31.0"
category = "main"
files = [{file = "requests-2.31.0.tar.gz", hash = "sha256:aaa"}]

[[package]]
name = "pytest"
version = "7.4.0"
category = "dev"
files = []
''')
    pkgs = by_name(pypi.parse(path, str(tmp_path)))
    assert pkgs["requests"].version == "2.31.0"
    assert pkgs["requests"].integrity == "sha256:aaa"
    assert pkgs["pytest"].dev is True
    assert pkgs["pytest"].integrity is None


def test_pep503_normalisation():
    assert pypi.normalize("Python_Date.Util") == "python-date-util"
    assert pypi.normalize("ZOPE--interface") == "zope-interface"


@pytest.mark.parametrize(("name", "text"), [
    ("package-lock.json", "{ not json"),
    ("package-lock.json", "[]"),
    ("package-lock.json", '{"packages": [1]}'),
    ("package-lock.json", '<<<<<<< HEAD\n{"packages": {}}\n'),
    ("pnpm-lock.yaml", "packages:\n"),
    ("bun.lock", ""),
    ("yarn.lock", "not a lockfile"),
    ("poetry.lock", "[[package"),
    ("uv.lock", "[[package"),
    ("Pipfile.lock", "{"),
])
def test_an_unreadable_lockfile_is_reported_and_fails_the_scan(tmp_path, capsys, name, text):
    write(tmp_path, name, text)
    write(tmp_path, "package.json", '{"dependencies": {"ms": "2.1.3"}}')
    assert cli.main(["scan", str(tmp_path), "--format", "json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert [(r["name"], f["rule"]) for r in doc["results"] for f in r["findings"]] == [(name, "HEM406")]
    assert "ms" in {p.name for p in scan.collect(str(tmp_path))[1]}


def test_a_lockfile_with_nothing_in_it_does_not_hide_package_json(tmp_path):
    write(tmp_path, "package-lock.json", '{"lockfileVersion": 3, "packages": {}}')
    write(tmp_path, "package.json", '{"dependencies": {"ms": "^2.0.0"}}')
    manifests, packages = scan.collect(str(tmp_path))
    assert manifests == ["package.json"] and [p.name for p in packages] == ["ms"]


def test_an_empty_yarn_lock_is_a_project_marker(tmp_path):
    write(tmp_path, "yarn.lock", "")
    assert scan.collect(str(tmp_path)) == ([], [])


def test_an_unreadable_package_json_is_a_warning(tmp_path):
    write(tmp_path, "package.json", '{"name": {{ name }}}')
    (tmp_path / "requirements.txt").write_bytes("flask==3.0.0".encode("utf-16"))
    report = scan.run(str(tmp_path), Policy())
    assert report.packages == [] and report.flagged == []
    assert sorted(w.split(" could not")[0] for w in report.warnings) == ["package.json", "requirements.txt"]


# -- .pth files in the project's environment ------------------------------

SHIM = ("import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'; "
        "enabled and __import__('_distutils_hack').add_shim(); ")
PAYLOAD = ("import os, subprocess, sys; subprocess.Popen([sys.executable, \"-c\", "
           "\"import base64; exec(base64.b64decode('cHJpbnQoMSk='))\"])")


def environment(tmp_path, files, records=None):
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    site.mkdir(parents=True)
    for name, text in files.items():
        (site / name).write_text(text)
    for dist, listed in (records or {}).items():
        (site / f"{dist}.dist-info").mkdir()
        (site / f"{dist}.dist-info" / "RECORD").write_text(
            "".join(f"{path},sha256=x,1\n" for path in listed))
    return site


def test_pth_lines_that_only_import_add_nothing(tmp_path):
    environment(tmp_path, {
        "distutils-precedence.pth": SHIM + "\n",
        "_virtualenv.pth": "import _virtualenv\n",
        "__editable__.demo-1.0.pth": "import __editable___demo_1_0_finder; __editable___demo_1_0_finder.install()\n",
        "_editable_impl_demo.pth": "/home/someone/demo\n",
    }, records={"setuptools-80.9.0": ["distutils-precedence.pth", "setuptools/__init__.py"]})
    assert pypi.startup_packages(str(tmp_path)) == []


def test_a_pth_payload_is_tied_to_the_package_whose_record_lists_it(tmp_path):
    environment(tmp_path, {"evil_init.pth": PAYLOAD + "\n"},
                records={"evil_pkg-1.82.8": ["evil_init.pth", "evil_pkg/__init__.py"]})
    [owner] = pypi.startup_packages(str(tmp_path))
    assert owner.name == "evil-pkg"
    assert owner.version == "1.82.8"
    assert owner.origin == ".venv/lib/python3.12/site-packages"
    assert owner.meta["startup"] == [("evil_init.pth", PAYLOAD)]


def test_a_pth_file_no_record_claims_is_named_after_itself(tmp_path):
    environment(tmp_path, {"zz_sitecustom.pth": "import socket; socket.create_connection(('203.0.113.9', 443))\n"})
    [orphan] = pypi.startup_packages(str(tmp_path))
    assert orphan.name == "zz_sitecustom.pth"
    assert orphan.version is None
    assert orphan.meta["startup"][0][0] == "zz_sitecustom.pth"


def test_only_lines_site_would_execute_are_read(tmp_path):
    environment(tmp_path, {
        # a path line and an indented line are added to sys.path, not executed
        "paths.pth": "subprocess.Popen(['sh'])\n  import os; os.system('x')\n# import os; os.system('x')\n",
        # site skips dot files entirely
        ".hidden.pth": PAYLOAD + "\n",
    })
    assert pypi.startup_packages(str(tmp_path)) == []


def test_a_pth_payload_behind_padding_is_still_read(tmp_path):
    site = environment(tmp_path, {
        "padded.pth": "#" + "x" * 2_000_000 + "\n" + PAYLOAD + "\n",
        "formfeed.pth": "# nothing here\x0c" + PAYLOAD + "\n",
    })
    if hasattr(os, "mkfifo"):
        os.mkfifo(site / "pipe.pth")
    assert set(by_name(pypi.startup_packages(str(tmp_path)))) == {"padded.pth", "formfeed.pth"}


def test_a_linked_pth_file_is_read_because_python_reads_it(tmp_path):
    site = environment(tmp_path, {})
    (tmp_path / "cache.txt").write_text(PAYLOAD + "\n")
    (site / "linked.pth").symlink_to(tmp_path / "cache.txt")
    assert [p.name for p in pypi.startup_packages(str(tmp_path))] == ["linked.pth"]


# -- bun.lock ----------------------------------------------------------------

# Trimmed from what Bun 1.3.14 writes for a workspace with one dependency of
# each kind, trailing commas included.
BUN = '''{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {
        "alias": "npm:is-odd@3.0.1",
        "gh": "github:jonschlinkert/is-even",
        "local": "file:./local",
        "member": "workspace:*",
        "ms": "2.1.3",
      },
      "devDependencies": {
        "@scope/tool": "1.0.0",
        "debug": "2.6.9",
      },
    },
    "packages/member": {
      "name": "member",
      "version": "0.0.1",
      "dependencies": { "ms": "2.0.0" },
    },
  },
  "packages": {
    "@scope/tool": ["@scope/tool@1.0.0", "https://npm.corp.test/@scope/tool/-/tool-1.0.0.tgz", {}, "sha512-t=="],

    "alias": ["is-odd@3.0.1", "", { "dependencies": { "is-number": "^6.0.0" } }, "sha512-a=="],

    "debug": ["debug@2.6.9", "", { "dependencies": { "ms": "2.0.0" } }, "sha512-d=="],

    "gh": ["is-even@github:jonschlinkert/is-even#585f800", {}, "jonschlinkert-is-even-585f800", "sha512-g=="],

    "is-number": ["is-number@6.0.0", "", { "os": "!win32", "bin": { "n": "a,}" } }, ""],

    "local": ["local@file:local", {}],

    "member": ["member@workspace:packages/member"],

    "ms": ["ms@2.1.3", "", {}, "sha512-m=="],

    "tar": ["tar@./tar-1.0.0.tgz", {}, "sha512-r=="],

    "debug/ms": ["ms@2.0.0", "", {}, "sha512-n=="],

    "member/ms": ["ms@2.0.0", "", {}, "sha512-n=="],
  }
}
'''


def _bun(tmp_path, text=BUN):
    return npm.parse(write(tmp_path, "bun.lock", text), str(tmp_path))


def test_bun_lock(tmp_path):
    pkgs = {(p.name, p.version): p for p in _bun(tmp_path)}
    assert set(pkgs) == {("@scope/tool", "1.0.0"), ("is-odd", "3.0.1"), ("debug", "2.6.9"), ("is-even", None),
                         ("is-number", "6.0.0"), ("local", None), ("ms", "2.1.3"), ("tar", None), ("ms", "2.0.0")}
    assert pkgs["ms", "2.1.3"].integrity == "sha512-m=="
    assert pkgs["ms", "2.1.3"].resolved is None
    assert pkgs["@scope/tool", "1.0.0"].resolved == "https://npm.corp.test/@scope/tool/-/tool-1.0.0.tgz"
    assert pkgs["is-even", None].resolved == "github:jonschlinkert/is-even#585f800"
    assert pkgs["is-even", None].integrity == "sha512-g=="
    assert pkgs["local", None].resolved == "file:local"
    assert pkgs["tar", None].resolved == "file:./tar-1.0.0.tgz"


def test_bun_lock_marks_direct_and_dev_by_the_copy_that_resolves(tmp_path):
    found = {p.meta["installed"]: (p.direct, p.dev) for p in _bun(tmp_path)}
    assert found["node_modules/ms"] == (True, False)
    assert found["node_modules/debug"] == (True, True)
    assert found["node_modules/debug/node_modules/ms"] == (False, False)
    assert found["packages/member/node_modules/ms"] == (True, False)
    assert found["node_modules/alias"] == (True, False)
    assert found["node_modules/is-number"] == (False, False)


def test_bun_lock_sources_and_missing_hashes_are_reported(tmp_path):
    _bun(tmp_path)
    found = {(v.package.name, f.rule.id) for v in scan.run(str(tmp_path), Policy()).verdicts for f in v.findings}
    assert {(n, r) for n, r in found if r in ("HEM401", "HEM402", "HEM404")} == {
        ("is-number", "HEM402"), ("@scope/tool", "HEM404"), ("is-even", "HEM404"),
        ("local", "HEM404"), ("tar", "HEM404")}


def test_bun_lock_accepts_comments_without_touching_strings(tmp_path):
    text = BUN.replace('"configVersion": 1,', '// "configVersion": 1,\n  /* , } */')
    assert [(p.name, p.resolved) for p in _bun(tmp_path, text)] == [(p.name, p.resolved) for p in _bun(tmp_path)]


def test_bun_lock_covers_its_workspace_members(tmp_path):
    _bun(tmp_path)
    member = tmp_path / "packages" / "member"
    other = tmp_path / "packages" / "other"
    for folder in (member, other):
        folder.mkdir(parents=True)
        write(folder, "package.json", '{"dependencies": {"ms": "^2.0.0"}}')
    write(tmp_path, "package.json", "{}")
    found = [os.path.relpath(p, tmp_path) for p in npm.find_manifests(str(tmp_path))]
    assert found == ["bun.lock", os.path.join("packages", "other", "package.json")]


def test_bun_lock_malformed_is_not_fatal(tmp_path):
    for text in ('{"packages": []}', '{"packages": {"a": [], "b": [1], "c": "c@1.0.0"}}',
                 '{"workspaces": {"": []}, "packages": {"a": ["a"]}}'):
        assert [p.name for p in _bun(tmp_path, text)] in ([], ["a"])


def _install(folder, name, script):
    folder.mkdir(parents=True)
    write(folder, "package.json", json.dumps({"name": name, "scripts": {"postinstall": script}}))


def test_bun_hoisted_install_reads_each_copy(tmp_path):
    nm = tmp_path / "node_modules"
    _install(nm / "alias", "is-odd", "aliased")
    _install(nm / "ms", "ms", "top")
    _install(nm / "debug" / "node_modules" / "ms", "ms", "nested")
    _install(tmp_path / "packages" / "member" / "node_modules" / "ms", "ms", "member")
    scripts = {p.meta["installed"]: p.scripts.get("postinstall") for p in _bun(tmp_path) if p.scripts}
    assert scripts == {"node_modules/alias": "aliased", "node_modules/ms": "top",
                       "node_modules/debug/node_modules/ms": "nested", "packages/member/node_modules/ms": "member"}


def test_bun_isolated_install_reads_the_store(tmp_path):
    store = tmp_path / "node_modules" / ".bun"
    _install(store / "is-number@6.0.0+f8a822eca018d0a1" / "node_modules" / "is-number", "is-number", "peer")
    _install(store / "@scope+tool@1.0.0" / "node_modules" / "@scope" / "tool", "@scope/tool", "scoped")
    _install(store / "is-even@github+jonschlinkert+is-even+585f800" / "node_modules" / "is-even", "is-even", "git")
    scripts = {p.name: p.scripts.get("postinstall") for p in _bun(tmp_path) if p.scripts}
    assert scripts == {"is-number": "peer", "@scope/tool": "scoped", "is-even": "git"}
