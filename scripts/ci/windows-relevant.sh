#!/usr/bin/env bash
# Can the change between BASE and HEAD behave differently on Windows?
#
#   scripts/ci/windows-relevant.sh BASE HEAD
#
# Exit 0: it can, so wait for the Windows run before merging. Exit 1: nothing
# found that can. Anything this cannot tell is 0, including a missing argument,
# a commit git does not know and a classifier that does not build. The rules are
# in winrel/.
set -uo pipefail

yes() {
  echo "windows-relevant: cannot tell: $*"
  exit 0
}

here="$(cd "$(dirname "$0")" && pwd -P)" || yes "no script directory"
tmp="$(mktemp -d)" || yes "cannot make a temporary directory"
trap 'rm -rf "$tmp"' EXIT
(cd "$here" && go build -o "$tmp/winrel" ./winrel) || yes "cannot build the classifier"

# git names the changed files from the top of the repository.
top="$(git rev-parse --show-toplevel)" && cd "$top" || yes "not in a repository"

status=0
"$tmp/winrel" "$@" || status=$?
[ "$status" -eq 1 ] && exit 1
exit 0
