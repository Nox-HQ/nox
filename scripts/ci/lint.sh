#!/usr/bin/env bash
# The Lint check, here: the golangci-lint version GitHub uses, over the whole
# tree. GitHub runs the same version through its action and reports only what a
# change adds, so this is the stricter of the two.
#
#   scripts/ci/lint.sh [golangci-lint arguments]   default: ./...
set -euo pipefail
. "$(dirname "$0")/lib.sh"

v="${GOLANGCI_LINT_VERSION#v}"
base="golangci-lint-$v-$(host_os)-$(host_arch)"
bin="$(fetch_tool golangci-lint \
  "https://github.com/golangci/golangci-lint/releases/download/$GOLANGCI_LINT_VERSION/$base.tar.gz" \
  "$base/golangci-lint")"
[ "$#" -gt 0 ] || set -- ./...
exec "$bin" run "$@"
