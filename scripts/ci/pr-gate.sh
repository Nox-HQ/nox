#!/usr/bin/env bash
# Scans the files changed since BASE with the ./nox just built and fails on a
# high or critical finding. Needs the history back to BASE.
#
#   scripts/ci/pr-gate.sh [BASE]   default: origin/main
#
# The path is the LAST positional argument by design; do not move it.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

[ -x ./nox ] || die "no ./nox here; run scripts/ci/build-and-scan.sh build first"
out="${NOX_PR_OUT:-}"
if [ -z "$out" ]; then
  if [ -n "${GITHUB_ACTIONS:-}" ]; then out=nox-pr; else out="$(mktemp -d)"; fi
fi
./nox scan \
  --format sarif,json \
  --output "$out" \
  --vex vex.json \
  --severity-threshold high \
  --changed-since "${1:-origin/main}" \
  --quiet \
  .
