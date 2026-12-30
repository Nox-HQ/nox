#!/usr/bin/env bash
# Released changelog sections are as in their tag. Needs the tags.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
NOX_CHANGELOG_TAGS=1 go test ./core/ruleledger/ -run TestReleasedSectionsAreAsInTheirTag -v
