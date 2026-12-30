#!/usr/bin/env bash
# The embedded tree-sitter modules rebuild byte for byte from their pins
# (ADR 0006, rule 1). Needs Docker.
#
#   scripts/ci/treesitter.sh [BASE]    with BASE, only when a path
#                                      treesitter.yml watches changed since it
set -euo pipefail
. "$(dirname "$0")/lib.sh"

if [ -n "${1:-}" ] && ! scripts/ci/triggered.sh treesitter.yml "$1"; then
  echo "tree-sitter rebuild skipped: nothing treesitter.yml watches changed since $1"
  exit 0
fi
exec scripts/treesitter/build.sh --check
