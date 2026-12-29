# Repo standards and requirements

What this repository must satisfy, and why. Items marked **now** are in place
as of 2026-09-26. Items marked **before public** gate the first public
release. Items marked **before directory** gate the submission to the Claude
and OpenAI plugin directories.

## Layout and hygiene (now)

- `maisecrets/` core, `hooks/` entry points, `harness/` live hook harness,
  `tests/` unit tests, `docs/` concept and decisions, `scripts/` tooling.
- Everything a hook runs lives inside the plugin folder. No symlink, no
  submodule, no binary, no package install at runtime (Claude directory
  checklist). The CI job `tree_types` (`scripts/tree_types.py`) refuses a
  symlink, a submodule and a binary in the whole tree. It allows data only: the
  gzip results in `bench/results/` and the PNG icons in `assets/`, each with
  the magic bytes of its type.
- `.gitignore` excludes caches and harness output. Nothing under
  `~/.maisecrets/` is ever committed.
- `LICENSE` Apache-2.0, `README.md` and `docs/HOW-IT-WORKS.md` describe what the plugin runs, writes,
  sends and fetches (the directory reviewer reads it), `CHANGELOG.md`.

## Git hooks (now)

- `.githooks/pre-commit`: staged diff through our own detector, manifests
  parse, plugin lint. It runs in seconds; the unit tests run once per push. Installed by `scripts/install-hooks.sh`, which pins
  `core.hooksPath` for this repo because the global `~/.git-hooks` would
  otherwise bypass it.
- `.githooks/pre-push`: refuses tag pushes, runs lint, the repository scan, the plugin lint, the
  file sizes of the release tree and the derived counts (seconds). The unit tests, the belief replay and the harness run in the merge
  request pipeline; `scripts/check_all.sh` runs all of them locally.

## CI on gitlab.com (now)

- `.gitlab-ci.yml`: workflow rules for MR pipelines, `main`, tags, schedules.
  Stages validate (manifests, `claude plugin validate --strict`, commit
  subject format, no secrets in tree, ruff), test (unittest, the Claude Code
  harness and the Codex harness against their fake upstreams, with an empty
  HOME and a dummy key, versions pinned), mirror, release. Two runner tags on two hosts:
  `docker-tests` (the default) runs the jobs that get no credential, `docker` runs every job with an
  environment or an OIDC token and the build of the published wheel.
- A merge request pipeline stops at its first red job (`auto_cancel: on_job_failure: all`), so it frees
  the runner (15 runner minutes after the first red job in !591). The GitHub matrix that `windows_macos`
  started runs on: the repository is public, its minutes are free, and a green run of the same tree is
  reused. Pipelines on `main`, tags and schedules run every job to the end.
- A test job on `main` does not run again when a merge request pipeline passed it on exactly the same git tree
  (`scripts/ci_reuse.py`, #122). In a merge request pipeline each test job records its pass as an artifact
  (`ci-tested/<job>.json`). On `main`, `reuse_mr_result` looks for a recent commit with the tree of `main`, asks
  GitLab for its last pipeline (green, on that commit, a merge request ref) and reads the record of each job from
  that ref. A job ends at once only when the record names the job, the commit, the tree and that pipeline. A
  missing or odd answer is no reuse, and the job runs its tests. Release, mirror and notify do not change.
- Release gate: the `release` job waits until the GitHub Actions matrix
  (Windows, macOS; Linux runs on GitLab) is green for the tested SHA on the public mirror
  (`scripts/wait_for_github_checks.py`, public API, no token). Windows was
  red across four releases on 2026-09-26 because nothing waited for it.
- A merge request into `next` that changes only measurement results (`bench/results/**`, `bench/HOLDOUT-LOG.md`,
  `docs/coverage.json`) or the format-watch snapshot (`docs/format-watch.txt`, `docs/format-watch-fp.txt`) runs the
  validate stage and the job `baseline_only` alone. That job runs the test modules that read those files
  (`scripts/mr_scope.py tests`). Every other change runs every test job as before. This includes `.gitlab-ci.yml`,
  because it holds the commands of each gate and the versions the harnesses test, and documentation, because tests
  read it. GitLab cannot say "only these paths changed", so the list `.code_paths` in `.gitlab-ci.yml` names every
  other path (`mr_scope.py globs` writes it). The guard of `baseline_only` (`mr_scope.py check`) reads the diff
  again: each changed entry must be a result path, a regular file (no symlink, no submodule, no executable), of a
  type that a baseline holds (`.json.gz`, `.json`, `.jsonl`, `.log`, `.md`, `.txt`, `SHA256SUMS`), and a binary
  only as gzip. Else the job fails. Its base is `CI_MERGE_REQUEST_TARGET_BRANCH_SHA` in a merged-results pipeline,
  else `CI_MERGE_REQUEST_DIFF_BASE_SHA`, fetched before the check. `tests/test_mr_scope.py` reads the rules as GitLab
  does, checks `.code_paths` against every file of the tree, and checks that each test module that reads a result
  file is in the list. Why: in the 14 days to 2026-11-19, 111 code merge requests into `next` used 8303 runner
  minutes in test jobs, and 38 merge requests without code used 477, about 13 each. Most of them changed only
  measurement results or the snapshot.
- Matrix in a merge request: the job `windows_macos` runs beside the Linux tests
  (`scripts/github_matrix.py mr`) in every merge request into `main`, and in a merge request into `next` unless it
  changes documentation or measurement results alone (the list in `.gitlab-ci.yml`: every folder a test reads, since the matrix runs the
  whole unit suite; a first list of platform paths let a POSIX-only import reach `next` untested, !194).
  The label `public-ci` runs it in any merge request (from the next pipeline on). The git hooks run no tests, so these jobs together are
  the test gate of a merge request: Linux on GitLab, Windows and macOS on GitHub. It merges the MR head into the current target branch (the
  head alone on a conflict), pushes that commit to the branch `ci-mr/<iid>-<sha12>` of the public CI
  repository `Mcpgate-de/maisecrets-ci`, waits for `.github/workflows/ci.yml` there and prints each
  failing test with the exception line. The workflow writes the failures as annotations
  (`github_matrix.py unit`), because the public API serves annotations without a token and the job log
  needs one. Each commit gets a new branch name, so no push needs force. The job deletes the older
  branches of the same MR and every `ci-mr/*` branch older than 14 days, so the branch of a merged MR
  goes with the first MR pipeline after 14 days. The label `no-public-ci` keeps an MR off GitHub (a
  fix that must stay private until its release). Every change runs the job: the tests read nearly every
  file of the tree, the docs included.
- Why a separate CI repository: an MR branch is no protected ref, so the key of this job is no
  protected variable. `MAISECRETS_GITHUB_MR_CI_KEY` (file variable, environment `mr-ci`, not
  protected) is a write deploy key of `Mcpgate-de/maisecrets-ci` alone. A leak writes that repository
  only. The mirror's key can push `main` and the tags of the install source, and stays protected. The
  workflow token is read-only in both repositories (`permissions: contents: read`).
- Release reuse: before the mirror job pushes a release candidate to `ci`, it looks for a green push run
  of the matrix whose commit has exactly the git tree of the candidate (`github_matrix.py reuse`, in
  the CI repository and in the mirror). A run counts only when every job ran and passed; a
  `pull_request` run tested GitHub's merge commit, another tree, and never counts. With a match, the
  mirror job writes the run into `release-matrix.json`, an artifact, and does not push. The release job
  reads it only for the commit of its own checkout and a run URL of the two repositories
  (`github_matrix.py reused`), logs the run and does not wait; a pipeline variable cannot stand in for
  it. The mirror job runs the same check before it skips the push. The tree matches when the MR was
  up to date with `main` at its last pipeline and nothing else merged before it. No match, or no
  answer from GitHub, is the push and the wait as before.
- A runner miss: a matrix job that GitHub never gave a runner ("not acquired": no runner, no step) runs once more by itself (`.github/workflows/rerun-no-runner.yml`, the run's own token with `actions: write`), and the GitLab wait waits up to 5 minutes for that attempt to start and then follows it. A test that failed and a second miss stay red. GitHub runs a `workflow_run` workflow from the default branch, so the file must be on `main` of the CI repository too.
- Matrix by hand: push the commit to the GitHub branch `ci-check` (pushed over each time; the rulesets
  protect only `main`, `release` and the tags `v*`; `release-claude` and `release-codex` must join them before a marketplace file names them). `.github/workflows/ci.yml` runs on it. No draft pull request
  and no new branch name: GitHub keeps listing a deleted pull-request branch.
- Vendored rulesets: Renovate keeps `maisecrets/detection/rules/` current (`renovate.json`). The job `renovate`
  runs self-hosted on a pipeline schedule with `RENOVATE_RUN=true`; on a schedule no other job runs.
  It reads the three `*_VERSION` files. For an upstream release at least 3 days old it runs the sync
  script of that ruleset (`postUpgradeTasks`), so the MR carries the version and the regenerated
  JSON together. The MR goes to `next`, and Renovate merges a patch or minor update itself once its
  pipeline is green (since 0.7.16; a merge into `next` releases nothing). A major update waits for a person
  (label `needs-review`). The update reaches `main` with the weekly release on Fridays, through the release
  gate, as a `deps(rules)` line. A version of detect-secrets or Presidio moved without its JSON is red
  (`scripts/check_vendored_rules.py`, `tests/test_vendored_rules.py`).

  The sync scripts execute no upstream code: betterleaks ships TOML, and the detect-secrets and Presidio
  regexes are read from their Python source as data (`scripts/_static_python.py` knows literals,
  f-strings, `+`, `.format`, `join`, `re.compile` and `Pattern(...)`, and refuses the rest; the
  Presidio wheel is checked against the sha256 PyPI lists, which proves only that the download is the
  file PyPI lists). A value built larger than 200,000 characters, a source file over 2 MB or a
  download over 20 MB is refused. A Presidio class the reading cannot take whole (another base form,
  two bases, a computed default, a duplicate name, patterns that are no literal list) stops the sync:
  Renovate then shows an artifact error on the MR instead of a ruleset with a rule missing. For
  detect-secrets v1.3.0 to v1.5.0 and Presidio 2.2.355 to 2.2.364 (five versions) this gives the same
  JSON byte for byte as executing the upstream code did. Three designs before this one were refused
  in review (2026-10-06): upstream code ran next to the Renovate token, next to the CI job token of
  the schedule's owner, or handed an artifact to a job with a push token.

  `RENOVATE_TOKEN` is the project access token `renovate-bot`, Developer, `api` and
  `write_repository`: it can open an MR, push an unprotected branch (also a branch of another
  open MR) and merge into `next`, and it cannot push to or merge into `main`, create a `v*` tag or read a CI variable (with the
  project's protection: `main` and `v*` tags for Maintainers only). It is protected (only protected
  branches and tags get it) and scoped to the environment `renovate` (on gitlab.com Free that names which
  job of this file gets it; it is no access control).

  What the weekly gate does instead of a review of each MR: a vendored ruleset is data the detector
  trusts. A new release can weaken or drop a rule, or bring a regex that backtracks. A dropped or weakened rule
  lowers the catalog coverage or a span, and the release gate stops (`--catalogs`, span by span). A regex
  that backtracks only on crafted text passes the gate's CPU check, which reads a normal text: read the diff of
  the rule ids before the Friday release. The 3-day wait
  is weaker for detect-secrets: a GitHub tag's date is set by its author, and a tag can move.
  `LICENSE-presidio` comes from the main branch, not from the release.

  Set in the GitLab project, not in this repository: the schedule and its variable, the token and its
  expiry (2027-10-05).

## Versions and releases (now)

- **The release gate runs before every release merge request** (`scripts/release_gate.py CANDIDATE OUT`, on a clean
  checkout of the head of `next`). It answers from the diff since the last `v*` tag whether the candidate needs to be
  measured again: a change of `maisecrets/detection/` runs Benchmark V3 for maisecrets on the candidate (about 40
  minutes, `bench/run_all_v3.sh`) and compares every span with the last release's results in `bench/results/`
  (`*-v3-<version>`); with `--holdout`, Holdout V2 runs too and its recall may not fall. A span the candidate masks
  worse stops the release until it is explained or fixed. A change of the other runtime files (hooks, mod, settings)
  asks for the harness and a live test between two sessions with `--plugin-dir`. Docs, bench and CI need nothing.
  The gate's report (`OUT/release-gate.md`) goes into the release merge request. It runs locally: the datasets are
  too large for CI.
- **The release gate also guards coverage and time.** `--catalogs DIR` measures the candidate on the catalog clones
  of `docs/coverage.json`: per catalog, the rules found bare and after a label may not fall. `--time` measures the CPU
  time of the last release and the candidate in turns on the same 1 MB text; the gate stops when the candidate takes
  more than 1.2 times the base and more than 0.5 s longer, and it reports the load average. The short prompt takes
  less than 1 ms, and its CPU time moves with the state of the host by up to 42 % at the same code, so two worker
  processes run blocks of it in turns, and the median ratio of the pairs may be at most 1.1
  (`scripts/time_detector.py --prompt-pair`, about 9 s a round). With `--keep` the gate writes the coverage of the release to `docs/coverage.json` and
  `docs/coverage-rules.txt`. On Mondays the scheduled job `coverage_drift` measures `main` on the newest catalogs and
  hands a new catalog rule that maisecrets misses even after a label to the weekly issue (docs/DETECTION-COVERAGE.md).
- **New token formats are watched daily.** Renovate keeps the vendored rule sets current; the scheduled job
  `format_watch` (`scripts/sort_format_watch.py`, #161) compares the public format lists with
  `docs/format-watch.txt`, probes each new or changed entry, and sorts it. `format_watch_publish` opens one merge
  request with the snapshot of the settled entries and one issue per entry for a person, and is red on the day it
  opens one. Whoever works the issue writes a prefix rule with a test when the format has a fixed prefix, or closes
  it as no secret and runs `python3 scripts/watch_formats.py update`. Why: the Storyblok token `sb_pat_` was in no
  vendored set, and 97 prefixed formats of the other catalogs were found only after a label (2026-10-22).
  On Mondays the scheduled job `format_intake` (`scripts/format_intake.py`) adds the changed entries (by rule
  fingerprint, `docs/format-watch-fp.txt`), the open "Token format:" reports and the posts about token formats in
  `docs/format-feeds.txt` to one queue, its artifact `format-intake/`. The job `format_queue_publish`
  (`scripts/format_queue_issue.py`, #307) files that queue and the gaps, candidates and drafts of `coverage_drift` as
  one issue per ISO week ("Format intake: week 2026-W53"; an existing one gets the new description). Why: the two jobs
  were red on every Monday with an item, and nobody opened the artifact. They are red now only when they fail
  themselves (a source or catalog not read, a crash), and the publisher only on its own failure. Every upstream fetch
  of these jobs and of `format_watch` tries again after an HTTP 429, a 5xx or a broken connection
  (`scripts/_fetch_retry.py`: 3 tries, Retry-After honoured, at most 120 s of waits); a write to GitLab only after a
  429, as the server may have made the issue. The POST of the weekly issue goes out once, also after a 429 (#308).
- **The extended baseline adds the newer sets.** `scripts/extended_baseline.py CANDIDATE OUT --v3 GATE_OUT` takes the
  gate's V3 results and adds, each in a section of its own: the other scanners of V3 (a stored result of 2026-10-21 is
  reused only when its cases, scoring, configuration and scanner version are unchanged, else the scanner runs again),
  nym and DialogPII, the GitHub-issues secret set and the catalog examples, and the structured corpus (set A dev and
  val, set B as a sealed holdout; a targeted regression benchmark, labelled so). It compares the candidate with the
  last release and with the published 0.7.3 baseline, V3 only; the new sets never enter those tables. The holdouts run
  once, on the final candidate, for totals only. With `--keep` it writes `bench/results/<date>-v3-<version>/extended/`
  as the gate does. `--plan` lists the runs and the reuse decisions; `--only GLOB` runs a part. `--resources`
  adds speed and resources per scanner (`scripts/measure_resources.py`: cold start, warm latency for a prompt, 10 KB
  and 1 MB, peak RSS, install footprint), one scanner at a time, with the machine and the load average.
  The other scanners do not depend on the candidate: `--competitors-only` runs them into a staging OUT ahead of
  time, and the final run takes them in with `--reuse-from STAGING` under the same rule (scoring, configuration,
  version and the loader of the sealed cases unchanged; a maisecrets result is never taken).
- **The gate's measurement is the next baseline.** The release commit changes only the version, so a second run of
  Benchmark V3 on the tag measures the same code. With `--keep` the gate writes its results to
  `bench/results/<date>-v3-<next version>`, with `measured.json` (the commit and the git tree of each runtime
  directory); that directory goes to `next` before the release merge request, so the baseline is in the repository
  when the release is. After the release, `python3 scripts/release_gate.py --verify-tag v<version>` checks in a second
  that the runtime directories of the tag are the measured trees. If one differs, the results are no baseline and the
  gate runs again on the tag. Why: until 0.7.6 the baseline was measured again after the release, 40 minutes for the
  same code, and the repository had it one release late (2026-10-22).
- **A baseline merge request runs only the checks of its files.** Its branch is `chore/baseline-<version>`, and the
  job `baseline_only` passes it only when every changed path is `bench/results/<run>/…`, `bench/HOLDOUT-LOG.md` or
  `docs/coverage.json` (`scripts/baseline_only.py`). Then it runs the test modules that read those files.
  The long jobs (unit, Python 3.9, the replay, both harnesses, the Windows and macOS matrix) skip it; the release
  merge request after it runs them on the same code. Why: a baseline ran the whole suite, 11 to 19 minutes and about
  54 CPU minutes on the runner, three times on 2026-11-05.
  Why: 0.7.6 lost a phone number on Nemotron's holdout split that a measurement of `dev` and `val` before the
  merge could not see; Benchmark V3 on the release found it (2026-10-22).

- Claude Code fetches a plugin update only when the `version` string in
  `.claude-plugin/plugin.json` changes (manifest reference, "version"). The
  bump is therefore the release, and it is never typed by hand.
- Commit subjects follow `type(scope): text`, types `feat fix perf security
  deps docs ci test chore build style refactor`, `!` or `BREAKING CHANGE` for
  a breaking change. CI job `commit_format` refuses anything else; the
  `.githooks/commit-msg` hook catches it before the commit.
- **The subject is the changelog line.** `feat fix perf security deps` are
  rendered into `CHANGELOG.md` under the next version, so write them for the
  user: what changed for them. `docs ci test chore build style refactor` are
  not rendered: a repository move, a CI change or a wording fix is not a
  release note. What operators need to know goes into this file, not into
  the changelog.
- `scripts/release.py` decides from the commits since the last `v*` tag
  whether there is a release (`feat fix perf security deps`, a breaking
  change, an untyped subject). A release moves only the last number. The
  middle or first number moves only with the owner's approval: the CI variable
  `MAISECRETS_RELEASE_BUMP=minor` or `=major` on that one pipeline. A breaking
  change is the `!` or a footer line `BREAKING CHANGE: …`, never the words in
  a sentence. A change of the library API (a new stable name, a deprecation,
  a removal) gets a footer line `API: <what changed>`; the notes list it under
  "API", whatever the type of its commit. It writes
  the version into the three manifests and a generated section into
  `CHANGELOG.md`.
- Release branches. Three GitHub branches hold only the runtime files of a release
  (`scripts/build_release_tree.py --flavor <flavor>`). Each move is one commit on top of the
  last one, never a force push. The tests, CI files, release scripts and developer docs are
  left out: the plugin never runs them, and the Anthropic directory blocked two versions on
  literals in the tests. `tests/test_release_tree.py` names the developer-only files and
  checks each flavor; no file of any flavor may reach 200 KB.

  | Branch | Flavor | Tree | Moved by | Read by |
  |---|---|---|---|---|
  | `release` | `directory` | runtime files; the directory's own `hooks/hooks.json`, `README.md`, `prefixes.json` and betterleaks parts | `mirror_tag`, every release, unless the directory hold is on | the Anthropic directory |
  | `release-claude` | `claude` | runtime files with `main`'s own `hooks/hooks.json` and `README.md`; betterleaks in parts (size) | `mirror_tag`, every release, before the directory hold | Claude Code, once `.claude-plugin/marketplace.json` names it (not yet) |
  | `release-codex` | `codex` | the `claude` tree plus `.codex-plugin/` and the skills' `agents/openai.yaml`, all under `plugin/` | `release_codex`: every tag pipeline while the project variable `MAISECRETS_CODEX_EVERY_RELEASE` is `true`; else the pipeline schedule with `MAISECRETS_SCHEDULE=release-codex`, or by hand in a tag pipeline for a security fix | Codex, once `.agents/plugins/marketplace.json` names it as a Git source with `path: plugin` (not yet) |

  `release_codex` takes the version that GitHub `main` already has, and its tag must be the
  tag of this project: a tag reaches GitHub only through `mirror_tag`, after `verify_release`.
  It does nothing when `release-codex` already has that version or a newer one. Codex is slow
  on purpose: it asks the person to trust the hooks again for each version, and lets prompts
  through until then. Without `.codex-plugin/` Codex reads `.claude-plugin/plugin.json`, whose
  `hooks` names the mod file, and loads no hook; `harness/codex.py --tree=codex` runs the
  hooks of the built tree in a real Codex.
- The directory hold: with `MAISECRETS_DIRECTORY_HOLD: "1"` in `.gitlab-ci.yml`, `mirror_tag`
  pushes GitHub `main` and the tag but not `release`, so the Anthropic directory sees no new
  version while one is in its review. The organisation marketplace (GitLab `main`,
  `notify_marketplace`) and a Codex install from GitHub `main` get every release. Set it to `"0"`
  to publish again; the next release carries every change since.
- The `release` job runs on every push to `main` after the tests, commits
  `chore(release): vX.Y.Z` with `ci.skip`, and pushes the tag `vX.Y.Z`. The tag
  pipeline validates again and mirrors. Nobody pushes a tag by hand: the
  pre-push hook refuses it.
- **After each release, `main` goes back into `next` at once.** The release commit exists only on `main`: it
  writes the version into the manifests and the generated section into `CHANGELOG.md`. Open a merge request
  `chore/main-into-next-<version>` (a merge of `origin/main` into `origin/next`, no other change) and merge it before
  the next change of `CHANGELOG.md` or a manifest reaches `next`. Why: without it, the next release merge request
  conflicts in `CHANGELOG.md`, and a push that fixes the conflict ends its auto-merge (0.9.13 and 0.9.19, !606).
- No changelog fragments and no build counter: the commit subjects are the changelog.
  A plugin version is read by users and by the updater, so it is real semver,
  derived from the commit types instead of claimed in a fragment.
- Credentials: `MAISECRETS_CI_PUSH_TOKEN` (project access token
  `maisecrets-ci-release`, `write_repository`, expires 2027-09-25) and
  `MAISECRETS_GITHUB_DEPLOY_KEY` (file variable, deploy key with write access
  on the GitHub repo only). Both protected, so only protected refs see them:
  `main` and the tags `v*` (protected tags, create level Maintainer). The
  first tag pipeline ran before the tags were protected and got an empty
  key variable; the mirror job now fails loudly on an empty key.

- claude.ai organisation marketplace: synced from the private GitLab project
  through a read-only project token (`claude-ai-org-sync`, Reporter,
  `read_api` + `read_repository`). "Sync automatically" wants a Standard
  Webhooks signature that gitlab.com does not send (403 on every delivery),
  so the tag pipeline's `notify_marketplace` job sends the signed push event
  itself (`scripts/notify_marketplace.py`, variables
  `MAISECRETS_CLAUDE_MARKETPLACE_URL` and `MAISECRETS_CLAUDE_WEBHOOK_SECRET`).
  Each further organisation adds the same pair with the suffix `_2`, `_3` and so
  on, and its own read-only project token; every pair gets the event.

## The detection core on PyPI

The library (`pyproject.toml`: `maisecrets/__init__.py` and `maisecrets/detection/`, no plugin code) goes to PyPI
under the name `maisecrets` with the version of the plugin release. The tag pipeline does it, after the release
gates, with no step of its own by hand:

1. `pypi_build` builds the wheel and the sdist once from the release commit of the tag (`python -m build`, pinned),
   writes `SHA256SUMS`, and runs `scripts/wheel_smoke.py --wheel <the built wheel> --release` on that file.
2. `pypi_testpypi` (GitLab environment `testpypi`) publishes these files to TestPyPI, and `pypi_publish`
   (environment `pypi`) the same files to PyPI, both with `scripts/pypi_publish.py`: Trusted Publishing (the job's
   OIDC token, `id_tokens` with the audience `testpypi` or `pypi`, exchanged for an upload token of minutes; no PyPI
   token is stored), then the index must list the version with the same sha256 per file, and a fresh venv installs
   `maisecrets==<version>` from the index alone and detects a probe value.
3. A version on an index is never replaced: a rerun of the same tag with the same files passes, other files under
   that version fail the job.

The CI variable `MAISECRETS_PYPI` switches it: `off` (the default in `.gitlab-ci.yml`), `testpypi` (TestPyPI only) or
`pypi` (TestPyPI, then PyPI), in lower case exactly; any other value is off. A project variable of that name
overrides the default. The publish jobs need the gates that `mirror_tag` needs (`verify_release`, `plugin_validate`,
`no_secrets_in_tree`, `manifests`, `lint`).

Who can publish: PyPI trusts a job of this project whose OIDC token names `.gitlab-ci.yml` and the environment of the
publisher; it does not check that the ref is protected (warehouse `oidc/models/gitlab.py`). A protected environment
would limit the jobs that may use `testpypi` and `pypi` to Maintainers, but protected environments are a Premium
feature of GitLab, and this project is on the Free plan: the API accepts the protection, the plan may not enforce it.
So anyone who can push a branch of this project (the Developer role, also a bot token) can write a job that publishes
under this name. Before `pypi` is switched on, the maintainer decides this: keep the Developer role to people and bots
that may publish, move the plan to Premium, or publish from a project only Maintainers can write.

The path from the public mirror (prepared, off until the maintainer turns it on): `.github/workflows/pypi.yml` runs
on a pushed `v*.*.*` tag of `Mcpgate-de/maisecrets`. It checks that the tag is on the release commit of the release job
(`scripts/verify_release_commit.py`, the checks of `verify_release`), builds once and smokes the wheel, and publishes
the same files to TestPyPI and then PyPI with `scripts/pypi_publish.py` (the job's OIDC token comes from GitHub with
the audience of the index). The deploy key of the GitLab mirror job (run from protected GitLab refs) and the org admins
write that repository; so on this path the right to publish belongs to whoever can run a pipeline on a protected
GitLab ref (main or a `v*` tag), and to the admins.

The maintainer sets it up once, in this order (the order matters: a workflow that names an environment that does not
exist creates it without any protection, and a run of a branch could then get a token):

1. In the repository settings, the environments `testpypi` and `pypi`, each with the deployment rule "Selected
   branches and tags: `v*`" (tags). Read them back with `gh api repos/Mcpgate-de/maisecrets/environments`.
2. The tag ruleset "protect release tags": add the rules creation and update for `v*`, with the bypass actors
   DeployKey and the admin role (without the bypass, `mirror_tag` cannot push the tag).
3. On TestPyPI and on PyPI, the trusted publishers of the GitHub type: owner `Mcpgate-de`, repository `maisecrets`,
   workflow `pypi.yml`, environment `testpypi` or `pypi` (the environment is required here, not optional).
4. The repository variable `MAISECRETS_PYPI` (`testpypi` or `pypi`).

Only one path publishes, and the index enforces it: each index keeps exactly one trusted publisher for `maisecrets`,
of the GitLab type or of the GitHub type, never both, so the other path cannot get a token. The variables only switch
a path on. The plugin release needs none
of these jobs, so a failing publish stops no release.

What the maintainer sets up once, outside this repository: an account on pypi.org and one on test.pypi.org, each with
two-factor authentication; the organization `mcpgate-de` on pypi.org; and on each index a pending trusted publisher
for the project `maisecrets` of the GitLab type with namespace `Sprinterli`, project `maisecrets`, top-level
pipeline file `.gitlab-ci.yml`, and environment `testpypi` (TestPyPI) or `pypi` (PyPI).

## Remotes (now)

- Primary: `gitlab.com/Sprinterli/maisecrets`, private; it is also the source
  the claude.ai organisation marketplace syncs from. Mirror:
  `github.com/Mcpgate-de/maisecrets`, public, the marketplace for everyone,
  written only by the CI `mirror` job (`origin/main` and tags, deploy key,
  host keys pinned in `.ci-known-hosts-github`). Nobody pushes to GitHub by
  hand. `github.com/Mcpgate-de/maisecrets-ci`, public, holds only the `ci-mr/*` branches of the merge
  request job and is no install source.
  A second private GitHub mirror for the organisation sync existed for
  two hours on 2026-09-26 and was removed once the GitLab source worked.
- GitLab stays under the personal namespace on purpose: a project inside a
  gitlab.com group on the Free tier cannot mint project access tokens, and
  a transfer drops the existing ones (measured 2026-09-26: the release token
  and the org-sync token were gone after the move and had to be recreated).
  The brand lives on GitHub (`Mcpgate-de`) and on the homepage, not in the
  GitLab path.

## Licensing (before public)

- Apache-2.0 for the plugin. A gateway-side implementation lives in its
  own repository under its own licence; this repo owns the protocol spec.
- Detection rules: betterleaks (MIT), Presidio (MIT) and detect-secrets
  (Apache-2.0) are vendored as data under `maisecrets/detection/rules/`, each with its
  licence file, version file and sync script. The six own rules in
  `detect.py` are plain regular expressions; `NOTICE` records every origin.

## Security and privacy (before public)

- `SECURITY.md` with a contact and a disclosure window.
- Threat model in `docs/`: what the vault protects against (values in cloud
  transcripts, plaintext on disk) and what it does not (another process of
  the same user, a compromised machine).
- Privacy statement for the directories: the plugin collects nothing and
  sends nothing. If an opt-in install counter is added, it needs its own
  paragraph and a URL.

## Directory submission (before directory)

- Claude: public GitHub repo, `.claude-plugin/plugin.json`, README ≥ 40 words,
  LICENSE, validation in the developer portal, security scan reads the source.
  The icon rule is stated only by the portal's `ICON_MISSING` finding, not in the
  manifest reference: `icon` in plugin.json, or `.claude-plugin/icon.svg|png`, or
  `assets/icon.*`, square, at least 128 px; without one the publisher's GitHub
  avatar is shown. The plugin sets `icon` and `assets/icon.*` but no
  `.claude-plugin/icon.*`, which the portal showed ahead of the field; `icon` is the raw GitHub URL of
  `assets/icon.png` on `main`, because the portal's listing preview renders a URL
  and shows only a letter for a path inside the plugin. An upload of a zip to a
  claude.ai account shows a generic tile.
- Codex: `.codex-plugin/plugin.json` is the compatibility manifest (a root
  `plugin.json` made Codex 0.157 find none of the hooks). Its `interface` block
  carries `composerIcon` and `logo` (square PNG, 512 px, like the examples in
  github.com/openai/plugins), the listing texts and the URLs. Codex reads
  `hooks/hooks.json` only while the manifest defines no `hooks` key. The release
  script bumps this manifest with the other two; `test_release_tools` checks it.
- OpenAI: verified identity, published privacy policy; for MCP plugins also
  website, support and terms URLs plus 5 positive and 3 negative test cases.
- Domain: `maisecrets.dev` is registered (2026-09-26) and is the
  `homepage` in the manifests; it points at the product page under
  mcpgate.de. `maisecrets.io` is not registered. The OpenAI route needs a
  website with privacy and support pages behind that domain.

### What the directory flags, and the answer in the release tree

The security scan of the directory held versions for these reasons. Each answer has a guard; do not undo one
without reading its reason.

| Finding | Cause | Answer | Guard |
|---|---|---|---|
| `UNPINNED_NPX` (0.5.15, 0.5.16) | a hook command with a variable, a substitution or an inline program | one program per hook (`directory_hooks`) | `test_release_tree` |
| `UNREAD_ASSET_REFERENCED` (2026-09-30) | `.codex-plugin/` and the skills' `agents/openai.yaml` name image files | not shipped | `test_release_tree` |
| `SECRET_IN_SCRIPT` (0.7.7, 0.7.8) | example values in `README.md` and `prefixes.txt`; no line named | `DIRECTORY-README.md` as README, `prefixes.json` | `test_release_tree` |
| `SECRET_IN_SCRIPT` (0.7.17) | a code comment with token-shaped examples, read for the first time after a file split | the comment names the form in words | none: write no token-shaped example in a comment |
| `SECRET_IN_SCRIPT` (risk) | literal public example keys in the betterleaks allow list | shipped as sha256 (`equalsAnySha256`) | `test_release_tree` |
| `RUNTIME_FETCH_EXEC` (0.7.17) | `docs/THREAT-MODEL.md` quotes the download-and-run commands that C21 guards | no `docs/` in the release tree | `test_release_tree` |
| `BINARIES_NOT_INSPECTED` (0.7.17 to 0.7.19) | a text file above the read limit (207 KB read, 271 KB held); the finding names only the largest file | split modules; betterleaks in parts under `PART_BYTES` | `test_every_file_is_small_enough_for_the_directory_to_read`, `FILE_BYTES` |
| "Code the directory may not be able to read" (probe of !731, 2026-12-01) | `import base64` and a b64decode in `maisecrets/detection/core.py` (`_pem_banner`); the other modules that decode passed | core.py decodes nothing: a check that needs the bytes of a base64 run lives in `value_checks.py` (`_b64_head`) | `test_the_detection_core_decodes_nothing` |

What stays, and why: `MOD_LOCAL_DATA_LEAVES`, `MOD_SESSION_DATA_LEAVES`, `MOD_RUNS_PROCESS`,
`MOD_PROCESS_COMMAND_COMPUTED` and `MOD_PRESENT` describe the mod itself, and "adds hooks" and "adds credential
forward" compare with the live version 0.5.9. Only a release without the mod or without hooks removes them; such
versions go to a reviewer ("Content policy review").

How to read the page:

- A split exposes text that the scan could not read before. A file split can thus bring new findings in old
  content. Run `scripts/scan_tree.py` and read the comments of the new files before the release.
- The page names only the rule of each finding, with no file or line. "Compared with vX: no new findings" is not
  reliable; compare the list of rules of each version.
- A version that only changes tests or docs does not release (`refactor`, `docs`, `test`). A change for the
  directory is `fix(directory): …`.

## Testing discipline (now)

- Unit tests: `python3 -m unittest discover -s tests`.
- Harness: `python3 harness/run.py`, fake upstream, every request body scanned.
- Every new guard gets a mutation probe: remove it, the harness or a test must
  go red. Probe results are recorded in `docs/TESTING.md` with the count.
