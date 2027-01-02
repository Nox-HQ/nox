# Checks

Every check that runs on a pull request is a script here. The GitHub workflows
call these scripts, so the same commands run on a developer's machine.
[`checks.yaml`](checks.yaml) holds the list of jobs and their counterparts, and
`parity_test.go` fails when the two drift apart. Versions are in
[`versions.env`](versions.env).

| GitHub job | On a developer's machine |
|---|---|
| Lint | `lint.sh` (whole tree; GitHub reports new issues only) |
| Test (ubuntu-latest) | `test-linux.sh --race` (Docker) |
| Test (macos-latest) | `test-mac.sh --race` |
| Test (windows-latest) | `windows-build.sh` compiles and vets only; `windows-relevant.sh BASE HEAD` says whether to wait for the run |
| Build & Scan | `build-and-scan.sh` (Docker for the image) |
| Nox PR Gate | `changelog.sh`, `build-and-scan.sh build`, `pr-gate.sh [BASE]` |
| Metamorphic invariance | `metamorphic.sh` |
| Rule behaviour diff | `rule-diff.sh [BASE]` (network, `gh`) |
| Tree-sitter rebuild | `treesitter.sh [BASE]` (Docker) |
| Signed darwin binary | `macos-hardened-runtime.sh [BASE]` (macOS) |
| VS Code extension | `vscode.sh` |
| Vee review | `vee review` on the head |

`windows-relevant.sh` says yes for Go lines that touch the system (files,
processes, permissions, paths compared as text), build tags, `go.mod`,
`.gitattributes`, the workflow jobs that test on Windows with the scripts they
run, and files whose line endings are not pinned. Comments, documentation and
pinned data do not count, and whatever it cannot tell is a yes. It is a
heuristic over changed lines: a Windows failure from slowness or chance, or from
a line that only feeds such code, is found by the run on `main`. The rules are
in [`winrel/`](winrel).

`test-linux.sh` and `test-mac.sh` run without the race detector unless given
`--race`. With `BASE`, a script skips when nothing its workflow watches changed
since that commit.

`test-linux.sh` runs on any host with Docker and Bash, Git Bash on Windows
included. At the start and in its result line it prints how many files it tested
and a fingerprint of them ([`linux/fingerprint.sh`](linux/fingerprint.sh)). Two
machines with the same fingerprint tested the same bytes.

## When to run what

A correction on the way gets the fast tests: `test-mac.sh`, `lint.sh` and the
self-scan. The strict run happens once, on the commit that is merged:

```bash
git fetch origin main
scripts/ci/before-merge.sh "$(git rev-parse HEAD)"
```

It runs every check above that can run on a Mac, `-race` on macOS and Linux
included: the cheap ones first, then the two suites at the same time, then
metamorphic and rule diff at the same time. The macOS suite runs on a fresh
clone of the commit and takes no result from Go's cache. Each line of the record
ends with the commit's tree: a merge or release commit with the same tree
(`git rev-parse COMMIT^{tree}`) holds what was tested. It wants the machine to itself (one
queue slot), 8 GB of memory for Docker and about 24 GB on the Mac. A failure
stops what runs beside it. It records one line per check outside the tree and,
called again, goes on where it stopped. It ends by saying whether the Windows
test on GitHub has to pass before the merge.

Where the merge requires GitHub's Linux test anyway, `NOX_LINUX_ON_GITHUB=1`
leaves the Linux suite out here. It is recorded as skipped, `may-merge.sh` then
asks GitHub for the result, and a later run without the setting makes up for it.

Then ask whether the merge is allowed:

```bash
scripts/ci/may-merge.sh PR "$(git rev-parse HEAD)"
```

It says no unless the strict run finished for this commit on `main` as it is now,
the last finished run on `main` is green, and Windows passed where it matters,
as did Linux where it was left to GitHub.
Whatever it cannot look up is a no. `--fixes-main` is for the change that repairs
a red `main`. A pull request from a fork is always a no: GitHub tests those.

Uploads (SARIF, artifacts), the fuzz targets on main and the scheduled jobs
happen on GitHub only.

The scripts run code from the tree with your rights. Run them on changes you
trust, not on a contribution you have not read.
