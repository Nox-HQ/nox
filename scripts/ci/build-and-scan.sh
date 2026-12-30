#!/usr/bin/env bash
# The steps of the "Build & Scan" job, except the precision gates
# (precision-gates.sh) and the uploads, which only GitHub does.
#
#   scripts/ci/build-and-scan.sh vet|build|self-scan|bench|docker
#   scripts/ci/build-and-scan.sh          all of them and the precision gates
set -euo pipefail
. "$(dirname "$0")/lib.sh"

run_vet() { go vet ./...; }

run_build() { make build; }

# A full scan for SARIF and the artifact. It never fails the job: severity is
# gated by pr-gate.sh. Go's flag.Parse stops at the first positional argument,
# so the path MUST come last.
run_self_scan() {
  ./nox scan --format all --output "${NOX_RESULTS_DIR:-nox-results}" --vex vex.json --quiet . || true
}

# The exit status is tee's, so a failing benchmark does not fail this step. That
# is how the workflow step behaved before it moved here.
run_bench() {
  set +o pipefail
  go test -bench . -benchtime 1x -run '^$' ./core/ | tee "${NOX_BENCH_OUT:-bench-results.txt}"
  set -o pipefail
}

# Builds the image and pushes nothing.
run_docker() {
  docker build \
    --build-arg VERSION=ci \
    --build-arg COMMIT="${GITHUB_SHA:-$(git rev-parse HEAD)}" \
    --build-arg DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -t nox:ci .
}

case "${1:-all}" in
  vet) run_vet ;;
  build) run_build ;;
  self-scan) run_self_scan ;;
  bench) run_bench ;;
  docker) run_docker ;;
  all)
    out="$(mktemp -d)"
    export NOX_RESULTS_DIR="${NOX_RESULTS_DIR:-$out/nox-results}"
    export NOX_BENCH_OUT="${NOX_BENCH_OUT:-$out/bench-results.txt}"
    run_vet
    run_build
    scripts/ci/precision-gates.sh
    run_self_scan
    run_bench
    run_docker
    echo "results in $out"
    ;;
  *) die "usage: $0 [vet|build|self-scan|bench|docker]" ;;
esac
