#!/usr/bin/env bash
# The VS Code extension type-checks and packages. Publishes nothing.
#
#   scripts/ci/vscode.sh install|typecheck|package
#   scripts/ci/vscode.sh          all three, on a copy of the tracked files
#
# Type-checking passed for weeks while the extension could not be packaged at
# all: vsce refuses when @types/vscode is newer than engines.vscode. Packaging
# is the check that answers "can this be installed".
set -euo pipefail
. "$(dirname "$0")/lib.sh"

run_install() { npm ci; }
run_typecheck() { npx tsc -p ./ --noEmit; }
run_package() { npx --yes "@vscode/vsce@$VSCE_VERSION" package --no-dependencies -o "${RUNNER_TEMP:-$(mktemp -d)}/nox.vsix"; }

case "${1:-all}" in
  install) cd editors/vscode && run_install ;;
  typecheck) cd editors/vscode && run_typecheck ;;
  package) cd editors/vscode && run_package ;;
  all)
    have="$(node -p 'process.versions.node.split(".")[0]')"
    [ "$have" = "$NODE_VERSION" ] || echo "note: node $have here, GitHub uses $NODE_VERSION"
    copy="$(mktemp -d)"
    trap 'rm -rf "$copy"' EXIT
    git ls-files -z -- editors/vscode | xargs -0 tar -cf - | tar -xf - -C "$copy"
    cd "$copy/editors/vscode"
    run_install
    run_typecheck
    run_package
    ;;
  *) die "usage: $0 [install|typecheck|package]" ;;
esac
