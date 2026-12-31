#!/usr/bin/env bash
# The whole suite on this Mac, against the working tree.
#
#   scripts/ci/test-mac.sh           plain
#   scripts/ci/test-mac.sh --race    as GitHub runs it (race and coverage)
#   ... [packages]                   default: ./...
#
# NOX_TEST_P (default 2) bounds how many packages are tested at once.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
[ "$(uname -s)" = Darwin ] || die "needs macOS"

mode=--plain
if [ "${1:-}" = "--race" ]; then
  mode=
  shift
fi

have="$(pnpm --version 2>/dev/null || true)"
[ "$have" = "$PNPM_VERSION" ] || die "pnpm $PNPM_VERSION is needed for the fix oracle, found '${have:-none}'"

# A setting or a token of this shell must not reach the tests.
for var in $(env | sed -nE 's/^((NOX_|CLAUDE|ANTHROPIC|GITHUB_)[A-Za-z0-9_]*)=.*/\1/p'); do
  case "$var" in
    NOX_TEST_P | NOX_CI_*) ;;
    *) unset "$var" ;;
  esac
done

export CI=true NOX_REQUIRE_PNPM=1 NOX_TEST_P="${NOX_TEST_P:-2}"
exec scripts/ci/test.sh ${mode:+"$mode"} "$@"
