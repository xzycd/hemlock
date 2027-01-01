<div align="center">

<img src="https://raw.githubusercontent.com/xzycd/hemlock/master/docs/banner.svg" alt="hemlock" width="820">

**Poison hemlock looks like parsley.**

Static supply-chain checks for npm and PyPI packages.

[![ci](https://github.com/xzycd/hemlock/actions/workflows/ci.yml/badge.svg)](https://github.com/xzycd/hemlock/actions/workflows/ci.yml)
[![pypi](https://img.shields.io/pypi/v/hemlock-scan)](https://pypi.org/project/hemlock-scan/)
[![python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/downloads/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)](#privacy-and-trust)

</div>

Hemlock reads a project's npm and PyPI dependencies and flags the ones that
behave like an attack: near-miss names, install hooks that download and run
code, obfuscated source, weak lockfile entries, publisher changes, missing
build provenance, and versions reported as malware. It never executes package
code, and it works offline unless you ask it not to.

<img src="https://raw.githubusercontent.com/xzycd/hemlock/master/docs/scan.svg" alt="hemlock scan on the bundled fixture: four packages linked by one install payload, then a typosquat of colors whose install script reads SSH keys" width="820">

That is a real scan of `examples/compromised-app`, cut down to the campaign
and one package. Every result carries the rule, the evidence, the remedy, and
the arithmetic behind its score.

## Install

```bash
pipx install hemlock-scan
```

`pip install hemlock-scan` works too. Python 3.11 or newer, and no runtime
dependencies.

## What it reports

The 32 rules cover seven areas:

| Area | Examples |
|---|---|
| Naming | typosquats, homoglyphs, dropped npm scopes |
| Install behavior | install hooks, downloads followed by execution, credential access, Python startup files |
| Source shape | obfuscation and dynamic execution |
| Lockfiles | unreadable lockfiles, swapped contents, floating versions, missing hashes, HTTP downloads, extra indexes |
| Registry trust | fresh or withdrawn releases, new publishers, missing repositories |
| Public records | build provenance, advisories, and exact malware reports |
| Correlated activity | one payload, one endpoint, or one new account across several packages |

Twenty rules run offline. Online mode adds twelve checks backed by public
npm, PyPI, and OSV endpoints. Run `hemlock rules` for the full list and
`hemlock explain HEMxxx` for the reason behind a rule.

An exact malware record is treated as a fact and settles the verdict. Other
signals are weighted: repeated findings in one category count less after the
first, and agreement across categories raises the result. A score of 85 or more
is critical, 60 or more high, 30 or more medium, and anything above zero low.
The build fails at high by default; change that with
`--fail-on low|medium|high|critical|never` or in `.hemlock.toml`.

### Packages judged together

Hemlock also compares the installed npm packages against each other. HEM801
finds the same install code under different owners, HEM802 finds a shared host
in install hooks or files, and HEM803 finds one account newly publishing
several packages. Linked packages are reported as a campaign above the rest,
as in the scan above, where four packages that each score low alone come out
critical together.

Payload and host checks need `node_modules` on disk, because a lockfile names
versions without containing their code. `--no-correlate` or `correlate = false`
turns the comparison off.

### Before you install

`hemlock check` judges package names before they reach a lockfile. Prefix
Python packages with `pypi:`; anything else is treated as npm.

<img src="https://raw.githubusercontent.com/xzycd/hemlock/master/docs/check.svg" alt="hemlock check on lodash, colorz and pypi:requsts: two near-miss names flagged medium, lodash clean" width="820">

## Use

```bash
hemlock scan .                    # scan a project offline
hemlock scan . --online           # add registry, provenance, and OSV checks
hemlock check chalk@5.6.1         # check a name before installing it
hemlock diff --since origin/main  # judge only dependency changes
hemlock history . --online        # check versions previously held in git
hemlock why left-pad              # show which dependency brought it in
hemlock baseline .                # accept the current backlog
hemlock explain HEM701            # explain one rule and its remedy
hemlock init                      # write config and a CI workflow
hemlock update                    # offer the right update command
```

Reports come as terminal text, Markdown, JSON, SARIF, or HTML.
`hemlock scan . --format html --output report.html` writes a page you can open
in a browser or attach to a ticket. Hemlock finds npm and Python manifests
anywhere below the directory you give it, including lockfiles and
requirements files, and reads installed source under `node_modules` or a local
virtual environment without following symlinked source files.

`hemlock diff` also compares two manifest files directly. `hemlock history`
reads lockfiles back through the mainline git history and shows when each
version arrived and left, which tagged releases shipped it, and whether OSV now
reports it as malware.

Exit codes are `0` when the threshold is clear, `1` when a finding reaches it,
and `2` when the command cannot run. `hemlock update` never installs anything
without asking.

## In CI

### GitHub Action

```yaml
- uses: actions/checkout@v7
  with:
    fetch-depth: 0
- uses: xzycd/hemlock@v0.10.0
  with:
    mode: diff
    online: true
```

The action runs hemlock from its own checkout, so the ref you pin is the code
that runs and nothing is installed from PyPI. Inputs:

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | directory to scan |
| `mode` | `scan` | `scan` for the whole tree, `diff` for what changed since `base` |
| `base` | | git revision for `diff`; a pull request's base branch if empty |
| `online` | `false` | add the registry, provenance, and OSV checks |
| `fail-on` | `high` | severity that fails the step |
| `format` | `terminal` | report printed to the log |
| `summary` | `true` | write a Markdown report to the job summary |
| `sarif` | `false` | upload SARIF to code scanning; needs `security-events: write` |

The `exit-code` output holds the result, and `sarif` the report's path.

### hemlock init

`hemlock init` writes `.hemlock.toml` and a fuller workflow: pull requests are
judged as diffs and get a comment with the report, pushes scan the whole tree,
and a weekly job checks lockfile history for versions reported since they were
installed. It pins hemlock and every third-party action to exact versions.

### pre-commit

```yaml
repos:
  - repo: https://github.com/xzycd/hemlock
    rev: v0.10.0
    hooks:
      - id: hemlock
```

The hook runs when a commit touches a manifest and judges what the commit adds,
the same way a pull request is judged. Use `hemlock-scan` instead to scan the
whole tree. Both are offline unless you add `args: [--online]`.

## Existing projects

A baseline lets an established project adopt hemlock without every old finding
failing CI:

```bash
hemlock baseline .
git add .hemlock-baseline.json
```

A committed baseline applies automatically. Its fingerprints include the
package version, so updating a dependency raises its findings again.
`--ignore-baseline` shows everything.

## Configuration

Configuration is optional. Put `.hemlock.toml` at the project root:

```toml
fail_on = "high"
fresh_days = 14
correlate = true

[[ignore]]
rule = "HEM201"
package = "esbuild"
reason = "compiles a reviewed native binary during installation"
expires = "2028-01-01"
```

Expired suppressions are reported instead of applied. Invalid configuration is
rejected with an error rather than replaced by defaults.

## Privacy and trust

Offline scans make no network requests. Online mode talks only to public npm,
PyPI, and OSV services, needs no account or API key, and sends no telemetry.
Responses are cached for six hours under `~/.cache/hemlock`.

Releases are built from version-matched tags through PyPI trusted publishing,
with no stored token and with PEP 740 attestations. Third-party actions are
pinned to full commit hashes.

## Limits

- Hemlock is not a complete CVE scanner. Use `osv-scanner`, `pip-audit`, or
  `npm audit` for full known-vulnerability coverage.
- It is not a sandbox and cannot prove a package is safe.
- Provenance rules read the registry's verified result. They do not yet verify
  the Sigstore bundle locally.
- Correlation reads install-time code that is on disk. A payload that only
  runs on import is outside it, and two packages that honestly vendor the same
  code can be linked; suppress HEM801 after review. It is npm-only today: a
  wheel has no install hooks, and PyPI does not record a publisher per version.
- HEM205 reads `.pth` files only in a virtual environment inside the project
  (`.venv`, `venv` or `env`), not in a system or user site-packages.
- Heuristics can produce false positives. Suppressions and baselines exist for
  reviewed cases.
- Only npm and PyPI are supported.

## Development

```bash
git clone https://github.com/xzycd/hemlock
cd hemlock
pip install -e ".[dev]"
ruff check hemlock tests tools
pytest -q
python3 tools/screens.py    # after changing the terminal output
```

Tests use local fixtures and stubbed registry responses. The README images are
rendered from the real output by `tools/banner.py` and `tools/screens.py`, and
a test fails when they drift. The project under `examples/compromised-app` is
inert: payloads are random text and every remote address is on an `.invalid`
domain. See [examples/README.md](examples/README.md) for the fixture map.

## Releasing

Only a version-matched tag can publish. Update `hemlock/__init__.py` and the
changelog, then tag the release commit once it is on the default branch:

```bash
git tag -s v0.10.0 -m "hemlock v0.10.0"
git push origin v0.10.0
```

The workflow runs lint, tests, and the known-bad fixture before it builds and
publishes the wheel and source archive.

## License

MIT. See [LICENSE](LICENSE).
