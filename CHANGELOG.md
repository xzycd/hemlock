# Changelog

## 0.10.0

Hemlock reads Bun projects, and closes four ways a lockfile could be edited
without showing up. A broken lockfile or a swapped package now fails a build
that used to pass.

- `bun.lock` is parsed, compared by `hemlock diff`, traced by `hemlock why`,
  and checked for missing hashes and sources outside the registry. Bun
  projects were read from `package.json` alone, so every range was reported as
  unpinned and no transitive package was seen.
- Install scripts and source are read from Bun's hoisted and isolated
  (`node_modules/.bun`) layouts, including nested copies and aliases. The older
  binary `bun.lockb` is still not read.
- A nested copy of a package that keeps the name and version of an honest one
  but downloads from another host is no longer folded into it. `scan` used to
  call that project clean.
- `hemlock diff` compares every version of a package in a lockfile. It matched
  on name alone, so a package held at two versions showed up as added on every
  change.
- `hemlock diff` reports an entry whose version stayed the same while its URL,
  index or hash changed, and shows what it was. Lockfile hashes from
  `poetry.lock`, `uv.lock`, `Pipfile.lock` and `requirements.txt` are now kept
  for this, so a `uv.lock` entry whose files carry no hash now gets HEM402.
- Added HEM406, high on its own, for a lockfile that does not parse. It used to
  hide the `package.json` beside it and exit 0 with "no manifests". The
  `package.json` is now read instead. A `package.json`, `pyproject.toml` or
  requirements file that does not parse gives a warning.
- `hemlock diff` exits 2 when a change leaves a lockfile unreadable.
- Added HEM407, high on its own, for a package whose version stayed the same
  while its contents changed: the hash was replaced, or it now comes from
  somewhere else with no matching hash. Moving to a mirror with the same hashes
  and moving a git dependency to a newer commit do not trigger it. Only
  `hemlock diff` can see it.
- Packages resolved through `registry.yarnpkg.com`, an alias of the npm
  registry, no longer get HEM404. Yarn 1 projects had one on every package.
- `hemlock history` no longer reads a commit with a broken lockfile as one where
  every package left. It keeps the versions from before and says so, so one
  exposure stays one window.
- Removed packages carry their version in every `diff` format.

## 0.9.0

Hemlock now compares installed npm packages for shared install code, hosts,
and newly used publisher accounts, and reports linked packages as one
campaign. Ordinary packages are flagged far less often, and a scan can be
written as a single HTML page.

- Added HEM801 to HEM803, campaign output in terminal, Markdown and JSON, and
  `--no-correlate` plus the `correlate` config option.
- Added an installed fixture whose four packages score low alone and critical
  when their shared payload is found.
- Added a CI check for that campaign and its severity.
- Added HEM205 for a `.pth` file in the project's virtual environment that
  decodes data, builds code, starts a process or opens a connection when
  Python starts. The finding names the package whose RECORD lists the file.
  Lines that only import a module, such as the setuptools distutils shim or an
  editable install's finder, are not reported.
- Names on the public npm and PyPI download lists no longer trigger the naming
  rules, and a second edit only counts as a near miss when both names are at
  least eight characters. `vitest` no longer reads as `vite`.
- Install scripts, runtime eval, floating ranges and missing provenance now
  score as background when nothing else is found. Next to any other finding
  they count in full.
- `prepare` scripts count only for git dependencies, because npm never runs
  them for a registry tarball. Campaign checks follow the same rule.
- `pnpm-lock.yaml` and `uv.lock` are parsed, compared by `hemlock diff`, and
  checked for missing hashes.
- HEM104 fires only when the scoped name it resembles is in wide use and the
  unscoped name is not. `babel-plugin-*` and `vue-*` packages no longer match
  on their prefix alone.
- A scope that publishes widely used packages now vouches for every name in
  it, so `@clerk/nextjs` no longer reads as `next` with an affix.
- HEM301 looks for escapes that spell out printable text, the marks an
  obfuscator leaves, and encoded data, whole or cut into many strings. A
  complete WebAssembly module is exempt. Unicode tables, data files and long
  minified lines no longer trigger it.
- HEM302 ignores comments, quoted code, declaration files, and calls that run
  one harmless fixed string, such as `eval("require")`. A fixed string that
  starts a process or opens a connection still counts.
- Added `--format html` to `scan`, `check` and `diff`: one self-contained page
  with the verdict, the campaign matrix, and each package's evidence, score
  arithmetic and fix. It loads nothing from the network, pins its only style
  and script under a strict Content-Security-Policy, and escapes every name
  and evidence string.
- Added `--output FILE` for every report format. The exit code is the same
  as printing the report, and `--output -` prints it.
- Campaign members in the terminal view now point at their campaign, such as
  `see C1 above, column 1`, instead of repeating its payload and endpoint.
  JSON, SARIF and Markdown still carry the full evidence.
- Wrapped lines no longer break inside hyphenated flags such as
  `--extra-index-url`, and registry links percent-encode package names.
- The exit line under the tally wraps to the terminal instead of running
  off the edge when it names several packages.
- Added a composite GitHub Action, so a workflow can use
  `xzycd/hemlock@v0.9.0`. It runs from its own checkout, writes a job summary,
  and can upload SARIF.
- Added pre-commit hooks: `hemlock` judges what a commit adds, `hemlock-scan`
  scans the whole tree. Both run only when a manifest changes.
- The README now shows real scan and check output, rendered to SVG by
  `tools/screens.py`. A test fails when the images drift from the output.
- Dependabot now bumps the CodeQL actions in one pull request.

Payload and host comparison require `node_modules` on disk. A lockfile alone
has no source code to compare.

## 0.8.1

- Registry tarball URLs are now recognized by their parsed hostname. A URL
  that merely contains an official registry name is correctly reported as an
  outside source.

## 0.8.0

- HTTP responses and gzip expansion now have size limits. Cache writes are
  atomic and cannot follow a destination symlink. The HTTP client accepts only
  credential-free HTTPS endpoints.
- `hemlock diff --since` rejects unknown or option-shaped git revisions
  instead of treating the whole lockfile as new.
- File-based source checks skip symlinks, OSV batch responses are validated,
  and requirements parsing handles equals-style index options and hyphenated
  VCS repository names.
- Bad policy files now return a clear configuration error. Invalid failure
  levels, negative freshness windows, malformed rule lists, and bad expiry
  dates no longer pass silently.
- Release and CI actions are pinned to full commits. Publishing is tag-only,
  build tools are versioned, and Dependabot keeps those pins current. A CodeQL
  workflow now checks pushes, pull requests, and the default branch each week.
- Ruff's security rules now run in the normal lint job. Deliberate subprocess
  and non-cryptographic random calls have narrow, documented exceptions.
- Private working notes stay out of Git and release archives. The public README
  is shorter and focused on installation, behavior, limits, and CI.

## 0.7.0

Every command in the tool read the working tree, which answers a question
about now. This release adds the one about then, which is the question people
ask on the morning a compromise is announced and the one a scanner reading
HEAD cannot answer at all.

### Added

- **`hemlock history`, for the question no other command can answer.**
  Everything here reads the working tree, which describes now. On the morning a
  compromise is announced the question is about then: were we ever on that
  version, for how long, and did anything install it. A scanner reading HEAD
  says clean, truthfully, about a question nobody asked.

  The answer is in git. A lockfile is a list of exact coordinates and it can
  only change in a commit that touches it, so reading those commits is a
  complete record of what an install would have resolved to rather than a
  sample of it. Every version the project ever pinned goes to osv.dev in one
  batch, and anything with a malware record comes back as a window: the commit
  that introduced it, the commit that removed it, and how long that took.

- **The releases you shipped while it was in the tree.** A date range is a
  fact about a lockfile; `shipped v1.4.0, v1.4.1` is the same fact in the form
  somebody has to act on, because those artifacts were built against it. Tags
  are matched by ancestry rather than by date: one counts when it contains the
  commit that introduced the version and not the one that removed it, which
  holds up when releases are cut from branches.

- **A weekly history job in the workflow `hemlock init` writes.** A malware
  record is usually published days after the package was live, so a scan that
  passed on Monday can be wrong about Monday by Friday. Nothing else in CI
  re-asks about versions the tree no longer holds.

- **`--package NAME`,** which needs no network and answers a question people
  have outside an incident: when did this arrive, what did it replace, and how
  long the current one has been there. Each version gets a band drawn against
  one axis, so two spans can be compared by eye.

### Changed

- **A clean online scan now says what it did not read.** The moment a reader is
  most likely to believe a clean tree means a clean project is the moment they
  have just been told nothing was flagged, so that block points at
  `hemlock history --online` rather than stopping at the good news.

## 0.6.0

The worst answer a scanner can give is a confident wrong one. `hemlock check`
printed `clean` for a name no registry has anything under, which covers both
the package you cannot install because you typed it wrong and the internal
name somebody else is free to publish over.

### Added

- **`HEM507`, for a name the registry has nothing under.** `hemlock check
  some-name-that-does-not-exist --online` printed `clean` and scored 0. The
  npm lookup had been recording that 404 as `unpublished` all along and no
  rule ever read the flag; the PyPI lookup did not record it at all. Both do
  now, and a name that resolves to nothing scores 35.

  Two different things produce that answer and the rule is written for both.
  One is a typo, where the name is the entire finding and there was nothing to
  install either way. The other is dependency confusion: an internal name is
  missing from the public registry only until somebody else publishes it,
  which is how Alex Birsan had code running inside Apple, Microsoft, PayPal
  and more than thirty other companies in 2021.

- **A headline for it, printed above the near-miss one.** Absence scores like
  any other finding rather than becoming a third state next to clean and
  flagged. `--fail-on`, the exit code, the baseline and both machine formats
  key on severity, so a new kind of result means teaching all of them what to
  do with it, and the answer every time is "treat it like a finding". What a
  state would have bought is wording, and the wording cost one line: a
  misspelled name is now told that it does not exist before it is told what it
  resembles.

### Fixed

- **`hemlock update` announced the command after running it.** The child
  process inherits stdout and writes to it immediately, while hemlock's own
  prints sit in a buffer whenever stdout is a pipe rather than a terminal.
  Redirected to a file or read back from a CI log, the whole of pip's output
  came out above the line explaining what was about to run. Interactive use
  was never affected, which is why it survived the release.

- **A 404 and a lookup that failed are different answers.** `Http.get`
  returned `None` for both, so nothing downstream could tell "npm has no
  package by that name" from "the request never completed". Left alone, that
  would have HEM507 announcing that chalk does not exist every time a DNS
  lookup was slow. An allowed 404 now returns `ABSENT`, which is falsy, so
  every `if not doc` that reads it as nothing usable still reads correctly.

- **A workspace member is not a missing package.** A monorepo lists its own
  workspaces in its lockfile and every one of them 404s on npm. The lockfile
  parser now marks entries keyed by a directory rather than an install path,
  and HEM507 stays quiet about those, about the symlinks npm writes for them,
  and about editable checkouts and git dependencies. HEM404 already says
  where all of those actually come from.

## 0.5.1

The first release that is actually on PyPI. 0.5.0 built a correct wheel and
uploaded nothing, because the trusted publisher had not been registered yet.

### Fixed

- **`hemlock check <name>` no longer calls signed packages unsigned.** PEP 740
  attestations attach to a file, so finding one needs a version. The npm branch
  resolved `latest` before looking and the PyPI branch did not, so a name given
  without a version skipped the lookup entirely and HEM601 fired on everything.
  hemlock's own release was the first thing it accused, which is how this was
  found: `hemlock check hemlock-scan --online` reported no build provenance for
  an artifact whose attestation is on PyPI right now.

- **A fresh release names the version it found.** HEM501 read `None published
  0 hours ago` for a package named without one. The registry now records what
  it resolved, and `pkg.version` still means what the manifest pinned, because
  HEM401 reads it to mean exactly that.

### Changed

- **Install instructions point at PyPI again.** `pipx install hemlock-scan`,
  and the workflow written by `hemlock init` installs the same. They pointed
  at git for three releases because nothing of that name was published. The
  test that guarded it now reads the distribution name out of `pyproject.toml`
  instead of hard-coding a URL, so a rename cannot go out while every
  generated workflow still names the old one.

- `hemlock update` needed no change to switch over. It asks PyPI first and
  falls back to the repository's tags, so a copy installed from git before
  0.5.0 landed still upgrades, and one installed from PyPI is told to use pip.

## 0.5.0

The theme is scale. A tool that is pleasant on a twelve package example and
unusable on a real monorepo has only been tested on the easy case.

### Added

- **`hemlock update`.** Checks PyPI, falls back to the repository's tags,
  works out whether this copy came from pipx, pip or a git checkout, and
  builds the right command. Then it shows you that command and asks. There is
  no silent self-update: a tool whose entire argument is that running somebody
  else's install step is the risk does not get to make an exception for its
  own. `--check` reports only, `--yes` skips the question, and with no
  terminal to answer at it prints the command and stops. `hemlock --update`
  is the same thing.

- **A generated banner**, at `docs/banner.svg`, drawn from the same glyph
  table and palette the terminal uses. A test regenerates it and fails if the
  committed file has drifted, so the README cannot end up advertising a
  version of the brand that no longer exists.

### Changed

- **A 55,000 package lockfile now scans in 1.7 seconds, down from 17.9.**
  Comparing every name against the typosquat corpus was 93% of the runtime.
  Two prefilters run before the dynamic programming now: strings within two
  edits differ in length by at most two, and in at most two distinct
  characters. Both are sound rather than heuristic, and a test checks every
  single-edit mutation of every corpus entry against the brute-force sweep
  they replaced. The affix rule was rebuilding its regexes per package, which
  is two and a half million cache lookups it no longer does.

- **Results group by their whole finding signature**, not by a single rule.
  Those 55,000 packages produced 4,745 findings in nine distinct shapes, so
  the report went from 999 lines to 69. High collapses too now, because
  sixteen byte-identical blocks is one finding and fifteen scrolls, and every
  member of a group carries the same score by construction. Reported malware
  and critical still always stand alone, and a group at or above your
  `--fail-on` threshold lists every name it holds rather than capping.

- **The nearest typosquat match is now the closest one**, and stable. The old
  sweep returned whichever match set iteration happened to reach first, so two
  runs could name different neighbours for the same package.

### Fixed

- **The wordmark shredded on a narrow terminal.** It read the report's width,
  which floors at 60 so report columns cannot collapse, and so never learned
  the terminal was 30 columns wide. There are four sizes now and it steps down
  rather than wrapping, ending at a plain name under about 34 columns.

## 0.4.1

### Added

- **`hemlock check`.** Judge a package by name, with no project around it:
  `hemlock check chalk@5.6.1 --online`. A scan tells you about a decision you
  already made; this answers the question you have a minute earlier, when a
  README has just told you to install something. Offline it is a name check
  and says so on its second line, because there is no source or lockfile
  behind a name typed into a shell. Online it reaches osv.dev, build
  provenance and publisher history, which is where it earns its keep.

- **Status words during a scan.** The line reads `Grazing…`, then something
  else five to ten seconds later. The bar underneath is still real progress
  through a real list; the word and the spinner are time passing and say
  nothing about how far along anything is.

- **The wordmark at the top of an interactive scan**, not only on bare
  `hemlock`. Off under CI, off without a terminal, off when stdout is
  redirected, off with `--no-logo` or `HEMLOCK_NO_LOGO`.

### Changed

- **The palette was a rainbow.** Magenta, orange, yellow, teal and green on
  one screen cannot be ranked at a glance, so the reader falls back on the
  numbers, which is what the colour was there to save them. Severity is now
  one warm ramp that heats up, purple is the brand and never means a severity,
  and low sits close to grey because a wall of low findings is background.

- **The live display moved onto its own thread.** It used to redraw from
  inside the work loop, so a scan blocked on a slow registry sat with a frozen
  spinner, which reads as a hung process.

### Fixed

- **CI had never passed.** The step that writes SARIF scanned the known-bad
  fixture without `--fail-on never`, so hemlock exited 1 by design and the
  step read that as its own failure. The weekly live-registry job had the same
  bug and its assertion was unreachable behind it. A test now fails if any
  step in `ci.yml` captures a report and gates on it.

- **CI ran on pushes to `main`.** The default branch is `master`, so no push
  to it ever ran the suite.

- **Evidence carried a typographic ellipsis.** Clipped evidence goes into
  JSON, SARIF and CI logs as well as onto a terminal, so the marker is three
  dots now. It was also the one non-ASCII character the ASCII fallback leaked.

## 0.4.0

The theme is the view. Every rule and every score from 0.3 is unchanged; what
changed is how much of it you can take in without reading.

### Added

- **A severity rail and a score gauge on every result.** The coloured edge
  down the left groups a package with its findings, and the bar in front of the
  number lets you rank eight results without reading any of them.

- **Direct colour.** The palette carries a 24-bit value and a 256-palette
  fallback for every entry, chosen from `COLORTERM`, `TERM` and `TERM_PROGRAM`.
  `--color always` now beats `NO_COLOR`, on the grounds that a flag typed just
  now is more specific than a variable exported months ago.

- **Clickable output.** Package names open their registry page and advisory ids
  open osv.dev, over OSC 8. Terminals that do not implement it ignore it; files
  and pipes do not, so links switch off when stdout is not a terminal.

- **`--format markdown`**, for scan and diff. Writes a GitHub callout, a table
  of findings and a folded evidence block, with a hidden marker so
  `gh pr comment --edit-last` replaces its own comment instead of stacking a
  new one on every push. `hemlock init` now writes that workflow.

- **A designed all-clear.** A clean scan says how much was read and, more
  usefully, which checks did not run. Anything else reads as a promise the tool
  cannot make.

- **A box around reported malware**, replacing the loose banner. It is the only
  box in the output, because the one rule that is not a judgement call should
  not look like the ones that are.

- `hemlock why` draws a route as a staircase rather than one line, since depth
  is what you are looking for. `hemlock rules` draws each weight beside its
  number. `hemlock explain` ends with the remedy.

- **A face.** Socrates drank hemlock, so the eyes are crossed out. It sits
  beside the wordmark and arrives a beat after the letters finish drawing.
  Terminals under 88 columns get the wordmark alone, because half a face
  wrapped onto the next line looks broken while no face looks deliberate.

- **Motion during a scan.** The spinner's colour walks up the purple ramp and
  back, over a bar whose leading cell is lit separately from its body. It runs
  on offline scans too, driven by real progress through the package list rather
  than a timer. Nothing is drawn for the first 150ms, so only a project big
  enough to make you wait ever sees it.

- **Repeated findings group.** One rule flagging thirty packages now prints
  once, with all thirty names, instead of thirty times with five lines each.
  Nothing at or above the `--fail-on` threshold is ever grouped, and critical
  and high never are, so whatever failed the build always gets its own block.

- **A scan that exits 1 says why**, and names the packages responsible. A wall
  of low-severity findings with a bare `1` at the end gives you no way to tell
  which line caused it, which is how a failing build becomes a build people
  rerun.

- **A release workflow.** Tagging publishes to PyPI over trusted publishing,
  with no API token in the repository, and attaches PEP 740 attestations. It
  refuses to publish if the tag does not match `__version__`, if the tests
  fail, or if the known-bad fixture has stopped being flagged.

### Fixed

- **The documented install command never worked.** `pip install hemlock-scan`
  and `pipx run hemlock-scan` have been in the README since 0.1 and nothing of
  that name has ever been on PyPI. That instruction was also written into the
  CI workflow `hemlock init` generates, so anyone who ran `init` got a pipeline
  that failed on its first run. Both now install from the repository, and a
  test pins it.

- **The version was written in two places and drifted.** `pyproject.toml` said
  `0.3.0` while the package said `0.4.0`, so the wheel carried the previous
  release number. Hatchling now reads it from `hemlock/__init__.py`.

### Changed

- Drawing primitives moved out of `report.py` into `ui.py`. `report.py` decides
  what goes on a line, `ui.py` decides how it looks.
- The ASCII fallback uses `+` for a finding branch so it stays distinguishable
  from the rail beside it.
- No line carries trailing whitespace.
- Counts of one are no longer pluralised.
- Repository links point at `github.com/xzycd/hemlock`, which is where the
  repository actually is.

## 0.3.0

The theme is adoption. Version 0.2 could tell you a lot about a codebase and
very little about what to do next, and it could not be introduced to a project
that already had a backlog.

### Added

- **Baselines.** `hemlock baseline` records every current finding as accepted.
  After that a scan reports only what is new, so a project with four hundred
  existing findings can adopt the tool on a Tuesday instead of never. A
  committed baseline applies automatically, because CI should stop failing on
  the backlog without anyone remembering a flag. `--ignore-baseline` shows
  everything again.

  The fingerprint includes the version, so a dependency that moves re-raises
  everything about itself. Accepting a finding in March says nothing about the
  release that landed last night.

- **`hemlock why <package>`.** Several rules ended by telling you to find out
  which dependency pulled a package in, which was poor advice from a tool that
  could not answer it. It can now: `graph.py` builds the edges from lockfiles
  it already read, following npm's own resolution order so a nested copy wins
  over a hoisted one. Transitive findings in the normal scan view gained a
  `via` line showing the route.

- **A remedy on every finding.** One imperative line per rule, kept together in
  `rules.py` rather than spread through the decorators, so the whole set can be
  read at once. A report where every third entry says "investigate further" is
  a report nobody acts on, and that only shows up side by side.

- **`hemlock init`.** Writes a commented `.hemlock.toml` and a GitHub workflow
  that judges pull requests as diffs and everything else as full scans. Neither
  file is overwritten if it already exists.

- **A wordmark.** Five rows of block letters in a purple gradient, from an
  alphabet that knows exactly seven letters. It animates in about 200ms on an
  interactive terminal and stays out of the way everywhere else: never under
  CI, never without colour, never in front of JSON.

- Scans report how long they took.

## 0.2.0

The theme is signals that only became available recently, plus a way to review
a change instead of a whole repository.

### Added

- **`HEM701`, known malware.** Queries osv.dev, which aggregates the OpenSSF
  malicious-packages feed, and reports when a record names the exact version
  installed. Withdrawn records are skipped: OSV pulled 157 false-positive
  malware reports in May 2026, and a scanner that keeps failing builds on a
  retracted record is worse than no scanner.
- **`HEM702`, published advisories**, from the same batched OSV request.
  Replaces the PyPI-only advisory check and now covers npm as well.
- **`HEM601` and `HEM602`, build provenance.** Reads npm SLSA attestations and
  PyPI PEP 740 attestations. `HEM602` fires when the repository that signed the
  build is not the repository the package points you at.
- **`hemlock diff`.** Scores only what a change added or moved, against two
  manifests or any git ref via `--since`. Exits non-zero on the same thresholds
  as `scan`.
- Rules can be marked `certain`, which settles a verdict without scoring it.
  Only `HEM701` is.
- Terminal output gained a malware banner, change markers in the diff view,
  staged progress with a spinner, and a request/cache line in online mode.

### Changed

- **Rule ids were renumbered.** `503→601`, `504→503`, `505→504`, `506→505`,
  `507→702`, `508→506`. Update `.hemlock.toml` if it names any of those. This
  was a pre-release cleanup and ids are stable from here.
- `HEM601` replaces the old "release is unsigned" check. Registry signatures
  are now universal enough to say nothing; provenance is the signal that
  replaced them.
- All online work goes through one cached HTTP layer, so OSV costs one batched
  request for the whole dependency list rather than one per package.

### Fixed

- **`HEM502` false positive on pinned older versions.** Prior publishers were
  taken from the most recent releases rather than the ones preceding the
  version in question, so `express@4.18.2` looked like an account takeover
  because the 5.x line has different maintainers.

## 0.1.0

First release. Twenty-three rules across naming, install-time execution, code
shape, pinning and registry trust. Terminal, JSON and SARIF output, a
transparent scoring model, and `hemlock explain`.
