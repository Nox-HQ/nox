#!/usr/bin/env bash
# What of the Windows test job can be checked without Windows: every package
# and test compiles and vets for it. Nothing runs, so this does not stand in
# for the run on GitHub.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
