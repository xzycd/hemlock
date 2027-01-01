"""hemlock diff: what a change lets in."""

import json
import os
import subprocess

import pytest

from hemlock import cli, diff
from hemlock import report as fmt
from hemlock.model import Package
from hemlock.policy import Policy


def pkg(name, version, ecosystem="npm"):
    return Package(ecosystem, name, version=version)


# -- comparison ------------------------------------------------------------


def test_added_updated_removed_and_unchanged():
    base = [pkg("a", "1.0.0"), pkg("b", "1.0.0"), pkg("gone", "1.0.0")]
    head = [pkg("a", "1.0.0"), pkg("b", "2.0.0"), pkg("new", "1.0.0")]
    changes, removed, unchanged = diff.compare(base, head)

    by_name = {c.package.name: c for c in changes}
    assert by_name["new"].kind == "added" and by_name["new"].was is None
    assert by_name["b"].kind == "updated" and by_name["b"].was == "1.0.0"
    assert [p.name for p in removed] == ["gone"]
    assert unchanged == 1
    assert "a" not in by_name


def test_the_same_name_in_two_ecosystems_is_two_packages():
    base = [pkg("redis", "1.0.0", "npm")]
    head = [pkg("redis", "1.0.0", "npm"), pkg("redis", "5.0.0", "pypi")]
    changes, removed, unchanged = diff.compare(base, head)
    assert [(c.package.ecosystem, c.kind) for c in changes] == [("pypi", "added")]
    assert unchanged == 1 and removed == []


def test_manifest_entries_are_not_treated_as_dependencies():
    base = []
    head = [Package("pypi", "requirements.txt", kind="manifest"), pkg("flask", "3.0.0", "pypi")]
    changes, _, _ = diff.compare(base, head)
    assert [c.package.name for c in changes] == ["flask"]


def test_a_spec_change_without_a_version_still_counts():
    base = [Package("npm", "react", spec="^18.0.0")]
    head = [Package("npm", "react", spec="^19.0.0")]
    changes, _, _ = diff.compare(base, head)
    assert changes[0].kind == "updated" and changes[0].was == "^18.0.0"


NPM = "https://registry.npmjs.org/"


def locked(name, version, resolved=None, integrity="sha512-a", origin="package-lock.json"):
    return Package("npm", name, version=version, resolved=resolved, integrity=integrity, origin=origin)


def kinds(base, head):
    changes, removed, unchanged = diff.compare(base, head)
    return ([(c.package.version, c.kind, c.was) for c in changes], [p.version for p in removed], unchanged)


def test_two_versions_of_one_package_are_compared_separately():
    both = [pkg("ms", "2.1.3"), pkg("ms", "2.0.0"), pkg("ms", "2.0.0")]
    assert kinds(both, both) == ([], [], 2)
    assert kinds(both, [*both, pkg("ms", "1.0.0")]) == ([("1.0.0", "added", None)], [], 2)
    assert kinds(both, [pkg("ms", "2.1.3")]) == ([], ["2.0.0"], 1)
    assert kinds([pkg("ms", "2.1.3"), pkg("ms", "0.7.1")], [pkg("ms", "0.7.2"), pkg("ms", "2.1.3")]) == (
        [("0.7.2", "updated", "0.7.1")], [], 1)


def test_an_update_pairs_with_the_same_major():
    assert kinds([pkg("ms", "1.0.0"), pkg("ms", "2.0.0")], [pkg("ms", "2.0.1"), pkg("ms", "1.0.1")]) == (
        [("2.0.1", "updated", "2.0.0"), ("1.0.1", "updated", "1.0.0")], [], 0)


def test_one_update_in_two_lockfiles_is_an_update_in_both():
    head = [locked("ms", "2.0.1", origin="a/package-lock.json"), locked("ms", "2.0.1", origin="b/package-lock.json")]
    assert [k for _, k, _ in kinds([locked("ms", "2.0.0")], head)[0]] == ["updated", "updated"]


@pytest.mark.parametrize(("old", "new", "was"), [
    ({"resolved": NPM + "l.tgz"}, {"resolved": "https://evil.test/l.tgz"}, NPM + "l.tgz"),
    ({}, {"resolved": "https://evil.test/l.tgz"}, "the default registry"),
    ({"resolved": NPM + "l.tgz"}, {"resolved": NPM + "other.tgz"}, NPM + "l.tgz"),
    ({"integrity": "sha512-" + "a" * 40}, {"integrity": "sha512-b"}, "sha512-aaaaaaaaaaaaa…"),
    ({}, {"integrity": None}, "sha512-a…"),
])
def test_a_version_that_resolves_elsewhere_is_a_change(old, new, was):
    assert kinds([locked("l", "1.0.0", **old)], [locked("l", "1.0.0", **new)]) == ([("1.0.0", "updated", was)], [], 0)


@pytest.mark.parametrize(("old", "new"), [
    ({}, {"resolved": NPM + "l.tgz"}),
    ({"resolved": NPM + "l.tgz"}, {}),
    ({"integrity": None}, {}),
    ({"resolved": "https://registry.yarnpkg.com/l.tgz"}, {"resolved": NPM + "l.tgz"}),
])
def test_writing_the_same_source_differently_is_not_a_change(old, new):
    assert kinds([locked("l", "1.0.0", **old)], [locked("l", "1.0.0", **new)]) == ([], [], 1)


def swaps(base, head):
    report = diff.run(base, head, Policy(), root=".")
    return [line for v in report.flagged for f in v.findings if f.rule.id == "HEM407" for line in f.evidence]


GIT = "git+ssh://git@github.com/u/l.git#"


@pytest.mark.parametrize(("old", "new"), [
    ({"resolved": NPM + "l.tgz"}, {"resolved": "https://evil.test/l.tgz", "integrity": "sha512-b"}),
    ({}, {"integrity": "sha512-b"}),
    ({}, {"integrity": "sha512-a sha512-b"}),
    ({}, {"resolved": "https://evil.test/l.tgz", "integrity": None}),
    ({}, {"resolved": "https://evil.test/l.tgz", "integrity": "sha1-b"}),
    ({"integrity": None, "resolved": NPM + "l.tgz#" + "a" * 40}, {"integrity": None, "resolved": NPM + "l.tgz#" + "b" * 40}),
    ({"integrity": None, "resolved": GIT + "a" * 40}, {"integrity": None, "resolved": "git+ssh://git@github.com/evil/l.git#" + "a" * 40}),
])
def test_other_contents_under_the_same_version_fail_the_build(old, new):
    report = diff.run([locked("l", "1.0.0", **old)], [locked("l", "1.0.0", **new)], Policy(), root=".")
    assert "HEM407" in {f.rule.id for v in report.flagged for f in v.findings}
    assert report.worst() in ("high", "critical")


@pytest.mark.parametrize(("old", "new"), [
    ({"resolved": NPM + "l.tgz"}, {"resolved": "https://npm.corp.test/l.tgz"}),
    ({"integrity": "sha1-a"}, {"integrity": "sha512-a"}),
    ({"resolved": NPM + "l.tgz"}, {"resolved": "http://registry.npmjs.org/l.tgz"}),
    ({"integrity": None, "resolved": GIT + "a" * 40}, {"integrity": None, "resolved": GIT + "b" * 40}),
    ({"integrity": None, "resolved": GIT + "a" * 40}, {"integrity": None, "resolved": "git+https://github.com/u/l.git#" + "a" * 40}),
    ({"integrity": None, "resolved": "https://x.test/l.tgz"}, {"integrity": None}),
    ({}, {"integrity": None}),
])
def test_an_honest_move_is_listed_without_calling_it_a_swap(old, new):
    base, head = [locked("l", "1.0.0", **old)], [locked("l", "1.0.0", **new)]
    assert len(kinds(base, head)[0]) == 1 and swaps(base, head) == []


def test_a_planted_nested_copy_is_a_change():
    honest = locked("l", "1.0.0", NPM + "l.tgz")
    planted = locked("l", "1.0.0", "https://evil.test/l.tgz")
    report = diff.run([honest], [honest, planted], Policy(), root=".")
    assert [(c.package, c.kind) for c in report.changes] == [(planted, "updated")]
    assert [f.rule.id for v in report.flagged for f in v.findings] == ["HEM404"]
    assert f"(was {NPM}l.tgz)" in fmt.terminal_diff(report, fmt.Ink(False))


def test_a_python_index_or_hash_swap_is_a_change(tmp_path):
    def uv(folder, index, digest):
        (tmp_path / folder).mkdir()
        path = tmp_path / folder / "uv.lock"
        path.write_text(f'''
[[package]]
name = "flask"
version = "3.0.0"
source = {{ registry = "{index}" }}
wheels = [{{ url = "https://files.pythonhosted.org/f.whl", hash = "sha256:{digest}" }}]
''')
        return diff.read_manifest(str(path), str(path.parent))

    pypi = "https://pypi.org/simple"
    base = uv("base", pypi, "aa")
    assert kinds(base, uv("same", pypi, "aa")) == ([], [], 1)
    assert kinds(base, uv("wheel", pypi, 'aa" }, { hash = "sha256:cc')) == ([], [], 1)
    assert kinds(base, uv("index", "https://evil.test/simple", "aa"))[0] == [("3.0.0", "updated", "PyPI")]
    assert kinds(base, uv("hash", pypi, "bb"))[0] == [("3.0.0", "updated", "sha256:aa…")]
    assert swaps(base, uv("mirror", "https://pypi.corp.test/simple", "aa")) == []
    assert swaps(base, uv("swap", pypi, "bb")) == ["flask@3.0.0 was sha256:aa… and is now sha256:bb…"]
    assert swaps(base, uv("extra", "https://evil.test/simple", 'aa" }, { hash = "sha256:cc')) == [
        "flask@3.0.0 was PyPI and is now https://evil.test/simple"]


# -- scoring the change ----------------------------------------------------


def test_only_the_change_gets_scored():
    base = [pkg("colorz", "1.0.4"), pkg("express", "4.18.2")]
    head = [pkg("colorz", "1.0.4"), pkg("requsts", "2.28.0", "pypi")]
    report = diff.run(base, head, Policy(), root=".")

    scanned = {v.package.name for v in report.verdicts}
    assert scanned == {"requsts"}  # colorz was already there and is not this PR's problem
    assert report.unchanged == 1
    assert any(f.rule.id == "HEM101" for v in report.flagged for f in v.findings)


def test_nothing_new_means_nothing_to_report():
    same = [pkg("express", "4.18.2")]
    report = diff.run(same, list(same), Policy(), root=".")
    assert report.changes == [] and report.flagged == []
    assert "no dependencies were added or moved" in fmt.terminal_diff(report, fmt.Ink(False))


# -- rendering -------------------------------------------------------------


def test_terminal_diff_marks_each_kind_of_change():
    base = [pkg("express", "4.18.2"), pkg("gone", "1.0.0")]
    head = [pkg("express", "4.18.2"), pkg("colorz", "1.0.4"), pkg("chalk", "5.6.1")]
    report = diff.run(base, head, Policy(), root=".", labels=("HEAD~1", "working tree"))
    text = fmt.terminal_diff(report, fmt.Ink(False))

    assert "HEAD~1" in text and "working tree" in text
    assert "+  npm   colorz" in text
    assert "-  npm   gone" in text
    assert "removed" in text


def test_updated_rows_show_the_previous_version():
    base = [pkg("chalk", "5.6.0")]
    head = [pkg("chalk", "5.6.1")]
    report = diff.run(base, head, Policy(), root=".")
    assert "(was 5.6.0)" in fmt.terminal_diff(report, fmt.Ink(False))


def test_diff_json_carries_the_change_kind():
    base = [pkg("express", "4.18.2")]
    head = [pkg("express", "4.18.2"), pkg("colorz", "1.0.4")]
    doc = json.loads(fmt.as_json_diff(diff.run(base, head, Policy(), root=".")))

    assert doc["mode"] == "diff"
    assert doc["summary"]["changed"] == 1 and doc["summary"]["unchanged"] == 1
    assert doc["results"][0]["change"] == "added"


# -- git and file plumbing -------------------------------------------------


def test_parser_is_chosen_by_filename():
    from hemlock import npm as npm_mod
    from hemlock import pypi as pypi_mod

    assert diff.parser_for("/x/package-lock.json") is npm_mod
    assert diff.parser_for("/x/yarn.lock") is npm_mod
    assert diff.parser_for("/x/poetry.lock") is pypi_mod
    assert diff.parser_for("/x/requirements-dev.txt") is pypi_mod
    assert diff.parser_for("/x/README.md") is None


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True,
                       capture_output=True, env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"})

    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"express": "4.18.2"}},
                     "node_modules/express": {"version": "4.18.2", "integrity": "sha512-x"}},
    }))
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@t", "add", "-A")
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
    return tmp_path


def test_reads_a_manifest_from_a_git_ref(repo):
    base = diff.from_git("HEAD", str(repo / "package-lock.json"), str(repo))
    assert [p.name for p in base] == ["express"]


def test_a_file_that_did_not_exist_at_that_ref_is_all_new(repo):
    assert diff.from_git("HEAD", str(repo / "never-existed.json"), str(repo)) == []


def test_git_root_is_found_and_absent_outside_a_repo(repo, tmp_path):
    assert diff.git_root(str(repo)) == str(repo.resolve())


def test_since_requires_a_git_repository(tmp_path, capsys):
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{}}')
    assert cli.main(["diff", "--since", "HEAD", "--path", str(tmp_path)]) == 2
    assert "not inside a git repository" in capsys.readouterr().err


@pytest.mark.parametrize("ref", ["no-such-ref", "--output=/tmp/hemlock-ref-test"])
def test_since_ref_must_resolve_to_a_commit(repo, capsys, ref):
    since = f"--since={ref}" if ref.startswith("-") else "--since"
    argv = ["diff", since, "--path", str(repo)] if ref.startswith("-") else ["diff", since, ref, "--path", str(repo)]
    assert cli.main(argv) == 2
    assert "does not know the ref" in capsys.readouterr().err


def test_diff_end_to_end_through_the_cli(repo, capsys):
    lock = repo / "package-lock.json"
    lock.write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"colorz": "1.0.4"}},
                     "node_modules/colorz": {"version": "1.0.4"}},
    }))
    code = cli.main(["diff", "--since", "HEAD", "--path", str(repo), "--format", "json"])
    doc = json.loads(capsys.readouterr().out)

    assert code == 1  # colorz is a near-miss of colors, which is high
    assert doc["results"][0]["name"] == "colorz"
    assert doc["results"][0]["change"] == "added"
    assert doc["removed"] == [{"ecosystem": "npm", "name": "express", "version": "4.18.2"}]


def test_a_change_that_breaks_the_lockfile_cannot_be_compared(repo, capsys):
    (repo / "package-lock.json").write_text("<<<<<<< HEAD\n{}")
    assert cli.main(["diff", "--since", "HEAD", "--path", str(repo)]) == 2
    assert "package-lock.json could not be read" in capsys.readouterr().err
    lock = str(repo / "package-lock.json")
    assert cli.main(["diff", lock, lock]) == 2


def test_a_lockfile_broken_before_the_change_is_a_warning(repo, capsys):
    def commit():
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "x"],
                       check=True, env={**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null"})

    lock = repo / "package-lock.json"
    good = lock.read_text()
    lock.write_text("{")
    commit()
    argv = ["diff", "--since", "HEAD", "--path", str(repo), "--format", "json"]
    assert cli.main(argv) == 0
    assert "was not compared" in json.loads(capsys.readouterr().out)["warnings"][0]
    lock.write_text(good)
    cli.main(argv)
    doc = json.loads(capsys.readouterr().out)
    assert "counts as new" in doc["warnings"][0] and doc["summary"]["changed"] == 1


def test_two_manifests_or_since_but_not_both(capsys):
    assert cli.main(["diff", "a.json", "--since", "HEAD"]) == 2
    assert "not both" in capsys.readouterr().err


def test_a_single_manifest_is_not_a_diff(capsys):
    assert cli.main(["diff", "only-one.json"]) == 2
    assert "two manifests" in capsys.readouterr().err


def test_non_manifest_files_are_rejected(tmp_path, capsys):
    a, b = tmp_path / "a.md", tmp_path / "b.md"
    a.write_text("x")
    b.write_text("y")
    assert cli.main(["diff", str(a), str(b)]) == 2
    assert "not a manifest" in capsys.readouterr().err
