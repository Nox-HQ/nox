#!/usr/bin/env bash
# The fix oracle runs real pnpm against a test-served registry
# (cli/fix_promise_e2e_test.go). npm ships on the runners; pnpm does not.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
npm install --global --ignore-scripts "pnpm@$PNPM_VERSION"
