#!/usr/bin/env bash
# Coverage of the profile test.sh wrote. GitHub treats install and check as
# advisory (continue-on-error).
#
#   scripts/ci/coverage.sh summary|install|check
set -euo pipefail
. "$(dirname "$0")/lib.sh"

case "${1:-}" in
  summary) go tool cover -func coverage.out ;;
  # The module is go.klarlabs.de/coverctl. github.com/pterm/coverctl, the path
  # installed @latest until 2026-12, does not exist: every run fell through to
  # "coverctl not available", and the first module published at that path would
  # have run on the runner with a write token.
  install) go install "go.klarlabs.de/coverctl@$COVERCTL_VERSION" ;;
  check) coverctl check --config .coverctl.yaml --profile coverage.out ;;
  *) die "usage: $0 summary|install|check" ;;
esac
