#!/usr/bin/env bash
# The SAST precision gates. Each scans one labelled corpus offline with the
# ./nox that `make build` produced and fails on ANY regression against the
# committed snapshot, overall or per rule (baseline.json records a floor per
# rule). --min-precision is a second, blunt floor: no rule that fired may score
# below it.
#
# Every language has its own corpus and snapshot, so a regression in one lexer,
# extractor or catalog block cannot hide behind the others. Where a corpus
# carries documented false negatives (its README.md says which), the snapshot
# pins them so they cannot be silently hidden.
#
#   scripts/ci/precision-gates.sh [language ...]   default: all; "main" is the
#                                                  Python/JS/Go corpus
set -euo pipefail
. "$(dirname "$0")/lib.sh"

[ "$#" -gt 0 ] || set -- main php java ruby rust csharp cpp perl scala kotlin \
  shell powershell swift objc lua clojure elixir dart groovy
[ -x ./nox ] || die "no ./nox here; run scripts/ci/build-and-scan.sh build first"

for lang in "$@"; do
  suite="testdata/precision-suite-$lang"
  [ "$lang" != main ] || suite=testdata/precision-suite
  echo "── SAST precision gate: $lang"
  ./nox bench --precision "$suite" --baseline "$suite/baseline.json" --min-precision 0.90
done
