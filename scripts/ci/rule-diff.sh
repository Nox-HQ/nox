#!/usr/bin/env bash
# The "Rule behaviour diff" job: the last release and this tree over the pinned
# real repositories of scripts/rule-diff-corpus.json.
#
#   scripts/ci/rule-diff.sh build|baseline|diff|report CODE
#   scripts/ci/rule-diff.sh [BASE]     all of them; with BASE, only when a path
#                                      rule-diff.yml watches changed since it
#
# Needs the network and, for the release download, `gh`. The binaries and the
# diff go into RULE_DIFF_DIR.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

retry() {
  local i
  for i in 1 2 3 4 5; do
    "$@" && return 0
    echo "attempt $i failed; retrying" >&2
    sleep $((i * 10))
  done
  return 1
}

run_build() { go build -o "$dir/nox-candidate" ./cmd/nox; }

# Authenticated and retried. Both requests used to be anonymous curl, so they
# shared the 60-per-hour budget of every job on the runner's IP and failed on a
# 403 throttle (seen on #687), turning the gate red for a reason that says
# nothing about rules.
run_baseline() {
  local tag ver tmp asset
  tag="$(retry gh release view --repo nox-hq/nox --json tagName -q .tagName)"
  ver="${tag#v}"
  asset="nox_${ver}_$(host_os)_$(host_arch).tar.gz"
  echo "baseline: $tag"
  tmp="$(mktemp -d)"
  retry gh release download "$tag" --repo nox-hq/nox --pattern "$asset" --output "$tmp/nox.tar.gz" --clobber
  # A developer's machine runs what it downloads with the developer's rights.
  if [ -z "${GITHUB_ACTIONS:-}" ]; then
    retry gh release download "$tag" --repo nox-hq/nox --pattern checksums.txt --output "$tmp/checksums.txt" --clobber
    [ "$(sha256_of "$tmp/nox.tar.gz")" = "$(awk -v a="$asset" '$2 == a {print $1}' "$tmp/checksums.txt")" ] ||
      die "$asset does not match the release's checksums.txt"
  fi
  tar xzf "$tmp/nox.tar.gz" -C "$tmp"
  mv "$tmp/nox" "$dir/nox-baseline"
  "$dir/nox-baseline" version
  # The ledger declares which release its entries are written against. Handing
  # the tag over lets the harness reject a ledger left behind by a release,
  # instead of matching entries against a comparison nobody is making.
  export RULE_DIFF_BASELINE_TAG="$tag"
  if [ -n "${GITHUB_ENV:-}" ]; then echo "RULE_DIFF_BASELINE_TAG=$tag" >>"$GITHUB_ENV"; fi
}

# Records the harness's exit status; report decides what it means.
run_diff() {
  set +e
  # $? after a pipe is tee's status, not the script's -- reading it would report
  # success no matter what the harness found.
  ./scripts/rule-diff.sh "$dir/nox-baseline" "$dir/nox-candidate" | tee "$dir/diff.txt"
  code="${PIPESTATUS[0]}"
  set -e
  if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "code=$code" >>"$GITHUB_OUTPUT"; fi
}

# Exit 2 means a scan did not RUN -- unambiguous, so it fails.
#
# Exit 1 means rule behaviour changed AND every negative delta is accounted for
# in scripts/rule-deltas.json. That is deliberately NOT a failure: most rule
# changes alter behaviour on purpose, and a check that goes red every time it
# works correctly is one people learn to ignore.
#
# Exit 3 IS a failure: a rule removed findings from a real repository with
# nothing saying why, or the ledger describes a drop that no longer happens.
run_report() {
  local code="$1"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "## Rule behaviour vs last release"
      echo
      echo '```'
      cat "$dir/diff.txt" 2>/dev/null || echo "(no output)"
      echo '```'
    } >>"$GITHUB_STEP_SUMMARY"
  fi

  case "$code" in
    0) echo "No rule-level change on the corpus." ;;
    1) echo "::notice title=Rule behaviour changed::Every negative delta is accounted for in scripts/rule-deltas.json. Review the summary and confirm each reason is the real one." ;;
    3)
      echo "::error title=Unexplained narrowing::A rule removed findings from a real repository with no entry in scripts/rule-deltas.json, or an entry no longer describes a real drop. See the job summary."
      exit 1
      ;;
    *)
      echo "::error title=Rule diff could not run::The harness failed (exit $code) -- a scan produced no findings.json, or the corpus is unusable. This check verified nothing."
      exit 1
      ;;
  esac
}

dir="${RULE_DIFF_DIR:-/tmp}"
case "${1:-}" in
  build) run_build ;;
  baseline) run_baseline ;;
  diff) run_diff ;;
  report) run_report "${2:-}" ;;
  *)
    if [ -n "${1:-}" ] && ! scripts/ci/triggered.sh rule-diff.yml "$1"; then
      echo "rule diff skipped: nothing rule-diff.yml watches changed since $1"
      exit 0
    fi
    dir="${RULE_DIFF_DIR:-$(mktemp -d)}"
    echo "binaries and diff in $dir"
    run_build
    run_baseline
    run_diff
    run_report "$code"
    ;;
esac
