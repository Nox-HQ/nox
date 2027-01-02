#!/usr/bin/env bash
# The strict run: everything GitHub checks before a merge that can run on this
# Mac, on exactly the commit that will be merged. Fetch first; the branch has to
# contain its base.
#
#   scripts/ci/before-merge.sh HEAD_SHA
#
# The cheap checks run first, one after the other. Then the two full suites run
# at the same time, and after them metamorphic and rule diff at the same time.
# The first failure stops whatever runs beside it. Each result is one line in a
# file outside the tree: commit, base, check, result (pass, fail, skip or
# cancelled), start (UTC), seconds and the commit's tree, which stays the same
# when the change is merged into that base. The macOS suite runs on a fresh clone
# of the commit, without Go's cached results: what decides is the content, not
# what this folder holds. Called again for the same commit on the
# same base, it goes on where it stopped; a result of any other commit counts for
# nothing. What the checks running side by side print goes to logs/ beside the
# file.
#
#   NOX_MERGE_BASE      what the commit is merged into (default origin/main)
#   NOX_MERGE_RESULTS   the file (default ~/.local/state/nox-ci/before-merge.tsv)
#   NOX_LINUX_ON_GITHUB 1 leaves the Linux suite to GitHub: recorded as skipped, and
#                       may-merge.sh then asks for GitHub's. Only where the merge
#                       requires that test
#   NOX_TEST_P          packages each suite tests at once (default 3)
#
# Exit 0 all passed, 1 a check failed, 2 refused to start.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

refuse() {
  echo "before-merge: $*" >&2
  exit 2
}

[ "$#" -eq 1 ] || refuse "usage: $0 HEAD_SHA"
[[ "$1" =~ ^[0-9a-f]{7,40}$ ]] || refuse "name the commit by its hash, not '$1'"
sha="$(git rev-parse --verify -q "$1^{commit}")" || refuse "git does not know $1"

clean() { [ -z "$(git status --porcelain --untracked-files=all)" ]; }
at_commit() { [ "$(git rev-parse HEAD)" = "$sha" ] && clean; }

[ "$(git rev-parse HEAD)" = "$sha" ] || refuse "HEAD is $(git rev-parse --short HEAD), not $1"
clean || refuse "the tree has changes that are not in $1"

base="${NOX_MERGE_BASE:-origin/main}"
base_sha="$(git rev-parse --verify -q "$base^{commit}")" || refuse "git does not know the base $base"
git merge-base --is-ancestor "$base_sha" "$sha" ||
  refuse "the branch is behind $base, so $1 is not what would be merged"

linux_on_github="${NOX_LINUX_ON_GITHUB:-}"
case "$linux_on_github" in
  "" | 1) ;;
  *) refuse "NOX_LINUX_ON_GITHUB is 1 or not set, not '$linux_on_github'" ;;
esac

results="${NOX_MERGE_RESULTS:-${XDG_STATE_HOME:-$HOME/.local/state}/nox-ci/before-merge.tsv}"
case "$results" in
  /*) ;;
  *) refuse "NOX_MERGE_RESULTS has to be an absolute path" ;;
esac
mkdir -p "$(dirname "$results")"
case "$(cd "$(dirname "$results")" && pwd -P)/" in
  "$(pwd -P)"/*) refuse "the results file has to be outside the tree" ;;
esac

# The run has a queue slot to itself, so a core limit of the caller's shell does
# not apply. The containers it starts carry its name.
unset GOMAXPROCS
export NOX_TEST_P="${NOX_TEST_P:-3}"
export NOX_CI_RUN="before-merge-$$"
logs="$(dirname "$results")/logs/${sha:0:12}"

# last_word NAME: how this check ended last, for this commit and base.
last_word() {
  [ -f "$results" ] || return 0
  awk -F'\t' -v c="$sha" -v b="$base_sha" -v n="$1" \
    '$1 == c && $2 == b && $3 == n { last = $4 } END { print last }' "$results"
}

# counted NAME: that was good. A Linux suite that was left to GitHub is open again
# when it no longer is.
counted() {
  case "$(last_word "$1")" in
    pass) ;;
    skip) [ "$1" != test-linux ] || [ -n "$linux_on_github" ] ;;
    *) return 1 ;;
  esac
}

tree="$(git rev-parse "$sha^{tree}")"
record() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$sha" "$base_sha" "$1" "$2" "$3" "$4" "$tree" >>"$results"
}

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# verdict NAME STATUS UNCHANGED STARTED T0: record how a check ended; fails if it
# did not pass.
verdict() {
  local result=pass
  [ "$2" -eq 0 ] || result=fail
  if ! "$3"; then
    result=fail
    echo "before-merge: the tree or HEAD changed while $1 ran" >&2
  fi
  record "$1" "$result" "$4" "$(($(date +%s) - $5))"
  [ "$result" = pass ] && return 0
  echo "before-merge: $1 failed (exit $2); stopping. Results: $results" >&2
  return 1
}

# check NAME COMMAND...: run it now.
check() {
  local name="$1" started t0 status=0 unchanged=true
  shift
  if counted "$name"; then
    echo "── $name: already done for this commit"
    return 0
  fi
  echo "── $name"
  started="$(now)"
  t0="$(date +%s)"
  "$@" || status=$?
  at_commit || unchanged=false
  verdict "$name" "$status" "$unchanged" "$started" "$t0" || exit 1
}

# The checks running side by side, each in a process group of its own so that it
# can be stopped with everything it started.
names=() pids=() starts=() t0s=()
running=0

# start NAME COMMAND...: in the background; finish waits for it.
start() {
  local name="$1" log
  shift
  if counted "$name"; then
    echo "── $name: already done for this commit"
    return 0
  fi
  mkdir -p "$logs"
  log="$logs/$name.log"
  rm -f "$log.status"
  echo "── $name started, output in $log"
  names[running]="$name"
  starts[running]="$(now)"
  t0s[running]="$(date +%s)"
  set -m
  (
    status=0
    "$@" || status=$?
    echo "$status" >"$log.status"
  ) </dev/null >"$log" 2>&1 &
  pids[running]=$!
  set +m
  running=$((running + 1))
}

# descendants PID: the processes started under it, however deep.
descendants() {
  local child
  for child in $(pgrep -P "$1" || true); do
    echo "$child"
    descendants "$child"
  done
}

# stop_all: end what still runs, record it as cancelled and remove the containers
# of this run.
stop_all() {
  local i all="" target alive _
  for ((i = 0; i < running; i++)); do
    [ -n "${pids[i]}" ] || continue
    # The group, and whatever left it for a group of its own.
    all="$all -${pids[i]} $(descendants "${pids[i]}" | tr '\n' ' ')"
    echo "before-merge: stopping ${names[i]}" >&2
    record "${names[i]}" cancelled "${starts[i]}" "$(($(date +%s) - t0s[i]))"
    pids[i]=""
  done
  running=0
  [ -n "$all" ] || return 0
  for target in $all; do kill -TERM -- "$target" 2>/dev/null || true; done
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    alive=false
    for target in $all; do
      if kill -0 -- "$target" 2>/dev/null; then alive=true; fi
    done
    "$alive" || break
    sleep 1
  done
  for target in $all; do kill -KILL -- "$target" 2>/dev/null || true; done
  command -v docker >/dev/null 2>&1 || return 0
  for target in $(docker ps -aq --filter "label=nox-ci.run=$NOX_CI_RUN" 2>/dev/null); do
    docker rm -f "$target" >/dev/null 2>&1 || true
  done
}
# The fresh clone the macOS suite runs on, removed however the run ends.
clone=""
drop_clone() {
  [ -n "$clone" ] || return 0
  chmod -R u+w "$clone" 2>/dev/null || true
  rm -rf "$clone"
}
trap 'stop_all; drop_clone' EXIT
trap 'exit 130' INT TERM HUP

# finish: wait for every started check; the first failure stops the rest. A check
# may write into the tree while another still runs, so until the last one ends
# only HEAD and the tracked files are compared.
finish() {
  local i left status log unchanged
  while :; do
    left=0
    for ((i = 0; i < running; i++)); do
      [ -n "${pids[i]}" ] || continue
      log="$logs/${names[i]}.log"
      if [ ! -s "$log.status" ] && kill -0 "${pids[i]}" 2>/dev/null; then
        left=$((left + 1))
        continue
      fi
      wait "${pids[i]}" 2>/dev/null || true
      pids[i]=""
      status="$(cat "$log.status" 2>/dev/null || echo 1)"
      rm -f "$log.status"
      unchanged=true
      { [ "$(git rev-parse HEAD)" = "$sha" ] && git diff --quiet HEAD; } || unchanged=false
      if ! verdict "${names[i]}" "$status" "$unchanged" "${starts[i]}" "${t0s[i]}"; then
        tail -n 40 "$log" >&2
        exit 1
      fi
      echo "── ${names[i]} passed"
    done
    [ "$left" -gt 0 ] || break
    sleep 1
  done
  if [ "$running" -gt 0 ] && ! at_commit; then
    for ((i = 0; i < running; i++)); do record "${names[i]}" fail "${starts[i]}" 0; done
    running=0
    echo "before-merge: the checks left the tree changed" >&2
    exit 1
  fi
  running=0
}

# filtered HOW NAME WORKFLOW COMMAND...: a check GitHub runs only for some paths.
# HOW is check or start.
filtered() {
  local how="$1" name="$2" workflow="$3"
  shift 3
  if scripts/ci/triggered.sh "$workflow" "$base_sha" "$sha"; then
    "$how" "$name" "$@"
  elif ! counted "$name"; then
    echo "── $name: skipped, nothing $workflow watches changed"
    record "$name" skip "$(now)" 0
  fi
}

# ./nox may be from another commit, so what needs it builds it first.
with_build() { scripts/ci/build-and-scan.sh build && "$@"; }

began="$(date +%s)"

# Quickest first, so that most failures show early.
check changelog scripts/ci/changelog.sh
check vet scripts/ci/build-and-scan.sh vet
check precision with_build scripts/ci/precision-gates.sh
check pr-gate with_build scripts/ci/pr-gate.sh "$base_sha"
check vscode scripts/ci/vscode.sh
check bench env NOX_BENCH_OUT="$(mktemp)" scripts/ci/build-and-scan.sh bench
# Its reports go outside the tree, which has to stay as committed.
check self-scan with_build env NOX_RESULTS_DIR="$(mktemp -d)" scripts/ci/build-and-scan.sh self-scan
check docker scripts/ci/build-and-scan.sh docker
check lint scripts/ci/lint.sh
filtered check macos-hardened macos-hardened-runtime.yml scripts/ci/macos-hardened-runtime.sh
check windows-build scripts/ci/windows-build.sh
filtered check treesitter treesitter.yml scripts/ci/treesitter.sh

if [ -z "$linux_on_github" ]; then
  start test-linux scripts/ci/test-linux.sh --race
elif ! counted test-linux; then
  echo "── test-linux: left to GitHub"
  record test-linux skip "$(now)" 0
fi
# Beside the results, not under /var: that is a link on macOS, and tests compare
# paths. Always the same folder: Go keys its build cache on the path, and a new
# one each run would fill the disk.
suite="$(cd "$(dirname "$results")" && pwd -P)/suite"
if ! mkdir "$suite" 2>/dev/null; then
  owner="$(cat "$suite/owner" 2>/dev/null || true)"
  [ -z "$owner" ] || ! kill -0 "$owner" 2>/dev/null ||
    refuse "another run (process $owner) is testing in $suite"
  chmod -R u+w "$suite" && rm -rf "$suite" && mkdir "$suite"
fi
clone="$suite"
echo "$$" >"$clone/owner"
mac_suite() {
  git clone -q --no-hardlinks . "$clone/nox" &&
    git -C "$clone/nox" -c advice.detachedHead=false checkout -q "$sha" &&
    "$clone/nox/scripts/ci/test-mac.sh" --race -count=1 ./...
}
start test-mac mac_suite
finish

start metamorphic scripts/ci/metamorphic.sh
filtered start rule-diff rule-diff.yml scripts/ci/rule-diff.sh
finish

# The seconds of each check, whenever it ran, and the time this call took.
echo
awk -F'\t' -v c="$sha" -v b="$base_sha" '
  $1 == c && $2 == b { if (!($3 in r)) order[++n] = $3; r[$3] = $4; s[$3] = $6 }
  END { for (i = 1; i <= n; i++) printf "  %-16s %-9s %5ds\n", order[i], r[order[i]], s[order[i]] }' "$results"
echo "  this call took $(($(date +%s) - began))s"

echo
# may-merge.sh asks for this line: a run that stopped halfway has none.
record complete pass "$(now)" "$(($(date +%s) - began))"
if [ "$(last_word test-linux)" = skip ]; then
  echo "before-merge: every check but the Linux suite passed for $sha. Results: $results"
  echo "Linux: wait for the Linux test on GitHub before the merge"
else
  echo "before-merge: every check passed for $sha. Results: $results"
fi
relevant=0
why="$(scripts/ci/windows-relevant.sh "$base_sha" "$sha")" || relevant=$?
if [ "$relevant" -eq 1 ]; then
  echo "Windows: can wait until after the merge"
else
  echo "Windows: wait for the Windows test on GitHub before the merge (${why#windows-relevant: })"
fi
echo "Not run here: the Vee review, which GitHub runs on the pull request, and the advisory coverage thresholds."
