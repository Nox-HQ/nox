#!/usr/bin/env bash
# The test suite as GitHub runs it on all three systems.
#
#   scripts/ci/test.sh [--plain] [packages]   default: ./...
#
# --plain leaves out the race detector and coverage, for a quick run here.
#
# The per-package budget is stated, not go test's unstated 10m default. Under
# -race, core took 263-600 s on the same commit depending on the runner (macOS
# arm64 queued onto slow capacity), so the default turned runner speed into a
# red PR. 20m is twice the slowest observed run; a real hang still fails, and
# report-only measurements are opt-in (NOX_MEASURE=1) rather than paid for on
# every run.
#
# NOX_TEST_P limits how many packages are tested at once.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

strict=1
if [ "${1:-}" = "--plain" ]; then
  strict=0
  shift
fi
[ "$#" -gt 0 ] || set -- ./...

flags=(-timeout 20m)
[ -z "${NOX_TEST_P:-}" ] || flags+=(-p "$NOX_TEST_P")
[ "$strict" = 0 ] || flags+=(-race -coverprofile=coverage.out)
exec go test "${flags[@]}" "$@"
