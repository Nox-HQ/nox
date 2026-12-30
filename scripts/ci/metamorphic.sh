#!/usr/bin/env bash
# Metamorphic invariance: a semantics-preserving edit to a file must not change
# nox's finding set (scripts/metamorphic/README.md).
#
#   scripts/ci/metamorphic.sh build|selftest|sweep
#   scripts/ci/metamorphic.sh          all three
set -euo pipefail
. "$(dirname "$0")/lib.sh"

run_build() { make build; }

# A gate that cannot go red is worthless. This proves the harness flags a real
# finding-removing edit, ignores pure line shifts, and catches a planted
# HEALTHCHECK false negative.
run_selftest() { python3 scripts/metamorphic/selftest.py --bin ./nox; }

# Exits non-zero on any surviving violation, writing a minimal repro.
run_sweep() {
  local out="${NOX_METAMORPHIC_OUT:-}"
  if [ -z "$out" ]; then
    if [ -n "${GITHUB_ACTIONS:-}" ]; then out=metamorphic-out; else out="$(mktemp -d)"; fi
  fi
  echo "repros, if any: $out"
  python3 scripts/metamorphic/harness.py --bin ./nox --results "$out"
}

case "${1:-all}" in
  build) run_build ;;
  selftest) run_selftest ;;
  sweep) run_sweep ;;
  all)
    run_build
    run_selftest
    run_sweep
    ;;
  *) die "usage: $0 [build|selftest|sweep]" ;;
esac
