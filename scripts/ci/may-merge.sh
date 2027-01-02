#!/usr/bin/env bash
# Whether a pull request of our own may be merged after its checks ran on this
# Mac. It only reads and says yes or no; it merges nothing.
#
#   scripts/ci/may-merge.sh PR HEAD_SHA [--fixes-main]
#
# Yes needs all of these, and whatever cannot be looked up is a no:
#   - the pull request is open, comes from this repository, still has this head
#     and goes into main
#   - the branch contains main as it is on GitHub now
#   - before-merge.sh finished for exactly this commit on exactly this main
#   - where the Linux suite was left to GitHub, GitHub's passed for this commit
#   - the last CI run of main that finished passed. --fixes-main is for the one
#     change that repairs a red main
#   - where a change can behave differently on Windows, the Windows test passed on
#     GitHub for this commit
#
#   NOX_MERGE_RESULTS   the file before-merge.sh wrote
#
# Exit 0 yes, 1 no, 2 wrong use.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

no() {
  echo "may-merge: no, $*" >&2
  exit 1
}
usage() {
  echo "usage: $0 PR HEAD_SHA [--fixes-main]" >&2
  exit 2
}

[ "$#" -ge 2 ] && [ "$#" -le 3 ] || usage
pr="$1" sha="$2" fixes_main=false
[[ "$pr" =~ ^[0-9]+$ && "$sha" =~ ^[0-9a-f]{40}$ ]] || usage
case "${3:-}" in
  "") ;;
  --fixes-main) fixes_main=true ;;
  *) usage ;;
esac
repo=Nox-HQ/nox

# ask PATH FILTER: one answer of GitHub's API; no answer or an empty one is a no.
ask() {
  local out
  out="$(gh api "repos/$repo/$1" --jq "$2" 2>/dev/null)" || no "GitHub does not answer for $1"
  [ -n "$out" ] || no "GitHub has nothing for $1"
  printf '%s\n' "$out"
}

is="$(ask "pulls/$pr" '[.state, .head.repo.full_name, .head.sha, .base.ref] | join(" ")')"
[ "$is" = "open $repo $sha main" ] ||
  no "#$pr is not an open pull request of this repository into main with the head $sha (it is: $is)"

main="$(ask commits/main .sha)"
git cat-file -e "$sha^{commit}" 2>/dev/null || no "git does not know $sha here; fetch first"
git merge-base --is-ancestor "$main" "$sha" 2>/dev/null ||
  no "the branch does not contain main ($main) as it is now"

results="${NOX_MERGE_RESULTS:-${XDG_STATE_HOME:-$HOME/.local/state}/nox-ci/before-merge.tsv}"
[ -f "$results" ] || no "before-merge.sh has not run ($results is missing)"
last="$(awk -F'\t' -v c="$sha" -v b="$main" '$1 == c && $2 == b { last = $3 " " $4 } END { print last }' "$results")"
[ "$last" = "complete pass" ] ||
  no "before-merge.sh did not finish for this commit on this main (last line: ${last:-none})"

# A run that is still going says nothing. A cancelled one is no pass.
ci="$(ask "actions/workflows/ci.yml/runs?branch=main&event=push&status=completed&per_page=1" \
  '.workflow_runs[0] | select(. != null) | [.conclusion, .head_sha] | join(" ")')"
if [ "${ci%% *}" != success ]; then
  "$fixes_main" || no "main is red: the last finished run, on ${ci#* }, is ${ci%% *}. Only the change that repairs it goes in (--fixes-main)"
  echo "may-merge: main is red (${ci%% *} on ${ci#* }), and this change is said to repair it"
fi

# on_github SYSTEM: how GitHub's own test on it ended for this commit.
on_github() {
  ask "commits/$sha/check-runs?check_name=Test%20($1)&filter=latest" \
    '[.check_runs[] | select(.app.slug == "github-actions") | .conclusion // .status] | if length == 0 then "missing" else unique | join(",") end'
}

linux="$(awk -F'\t' -v c="$sha" -v b="$main" '$1 == c && $2 == b && $3 == "test-linux" { last = $4 } END { print last }' "$results")"
if [ "$linux" = skip ]; then
  linux="$(on_github ubuntu-latest)"
  [ "$linux" = success ] || no "the Linux suite was left to GitHub, and its Linux test is: $linux"
fi

relevant=0
why="$(scripts/ci/windows-relevant.sh "$main" "$sha")" || relevant=$?
if [ "$relevant" -ne 1 ]; then
  windows="$(on_github windows-latest)"
  # GitHub tests a change of documents on one system, and some of them end up here.
  [ "$windows" != missing ] || windows="missing. If GitHub did not start it: gh workflow run ci.yml --ref BRANCH"
  [ "$windows" = success ] ||
    no "this change can behave differently on Windows (${why#windows-relevant: }), and its Windows test is: $windows"
fi

echo "may-merge: yes, #$pr at $sha"
