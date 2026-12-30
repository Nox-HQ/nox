#!/usr/bin/env bash
# The strict run: everything GitHub checks before a merge that can run on this
# Mac, on exactly the commit that will be merged. Fetch first; the branch has to
# contain its base.
#
#   scripts/ci/before-merge.sh HEAD_SHA
#
# It runs one check after the other and stops at the first failure. Each result
# is one line in a file outside the tree: commit, base, check, result, start
# (UTC) and seconds. Called again for the same commit on the same base, it goes
# on where it stopped; a result of any other commit counts for nothing.
#
#   NOX_MERGE_BASE      what the commit is merged into (default origin/main)
#   NOX_MERGE_RESULTS   the file (default ~/.local/state/nox-ci/before-merge.tsv)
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

results="${NOX_MERGE_RESULTS:-${XDG_STATE_HOME:-$HOME/.local/state}/nox-ci/before-merge.tsv}"
case "$results" in
  /*) ;;
  *) refuse "NOX_MERGE_RESULTS has to be an absolute path" ;;
esac
mkdir -p "$(dirname "$results")"
case "$(cd "$(dirname "$results")" && pwd -P)/" in
  "$(pwd -P)"/*) refuse "the results file has to be outside the tree" ;;
esac

counted() {
  [ -f "$results" ] || return 1
  awk -F'\t' -v c="$sha" -v b="$base_sha" -v n="$1" \
    '$1 == c && $2 == b && $3 == n && ($4 == "pass" || $4 == "skip") { found = 1 } END { exit !found }' "$results"
}

record() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$sha" "$base_sha" "$1" "$2" "$3" "$4" >>"$results"
}

# check NAME COMMAND...
check() {
  local name="$1" started t0 status=0 result=pass
  shift
  if counted "$name"; then
    echo "── $name: already done for this commit"
    return 0
  fi
  echo "── $name"
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  t0="$(date +%s)"
  "$@" || status=$?
  [ "$status" -eq 0 ] || result=fail
  if ! at_commit; then
    result=fail
    echo "before-merge: the tree or HEAD changed while $name ran" >&2
  fi
  record "$name" "$result" "$started" "$(($(date +%s) - t0))"
  if [ "$result" != pass ]; then
    echo "before-merge: $name failed (exit $status); stopping. Results: $results" >&2
    exit 1
  fi
}

# filtered NAME WORKFLOW COMMAND...: a check GitHub runs only for some paths.
filtered() {
  local name="$1" workflow="$2"
  shift 2
  if scripts/ci/triggered.sh "$workflow" "$base_sha" "$sha"; then
    check "$name" "$@"
  elif ! counted "$name"; then
    echo "── $name: skipped, nothing $workflow watches changed"
    record "$name" skip "$(date -u +%Y-%m-%dT%H:%M:%SZ)" 0
  fi
}

# ./nox may be from another commit, so what needs it builds it first.
with_build() { scripts/ci/build-and-scan.sh build && "$@"; }

# Cheap ones first, so that most failures show early.
check lint scripts/ci/lint.sh
check vet scripts/ci/build-and-scan.sh vet
check changelog scripts/ci/changelog.sh
check precision with_build scripts/ci/precision-gates.sh
check pr-gate with_build scripts/ci/pr-gate.sh "$base_sha"
check self-scan with_build scripts/ci/build-and-scan.sh self-scan
check vscode scripts/ci/vscode.sh
check windows-build scripts/ci/windows-build.sh
check bench env NOX_BENCH_OUT="$(mktemp)" scripts/ci/build-and-scan.sh bench
check metamorphic scripts/ci/metamorphic.sh
filtered rule-diff rule-diff.yml scripts/ci/rule-diff.sh
filtered treesitter treesitter.yml scripts/ci/treesitter.sh
filtered macos-hardened macos-hardened-runtime.yml scripts/ci/macos-hardened-runtime.sh
check docker scripts/ci/build-and-scan.sh docker
check test-mac scripts/ci/test-mac.sh --race
check test-linux scripts/ci/test-linux.sh --race

echo
echo "before-merge: every check passed for $sha. Results: $results"
relevant=0
why="$(scripts/ci/windows-relevant.sh "$base_sha" "$sha")" || relevant=$?
if [ "$relevant" -eq 1 ]; then
  echo "Windows: can wait until after the merge"
else
  echo "Windows: wait for the Windows test on GitHub before the merge (${why#windows-relevant: })"
fi
echo "Not run here: the Vee review, which GitHub runs on the pull request, and the advisory coverage thresholds."
