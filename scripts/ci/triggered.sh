#!/usr/bin/env bash
# Would the pull_request paths of a workflow start it for what changed since
# BASE? Exit 0 yes, 1 no. Anything unclear is yes.
#
#   scripts/ci/triggered.sh WORKFLOW-FILE BASE [HEAD]
#
# Reads the paths from the workflow, so there is one list. Knows the two forms
# used there, an exact path and dir/**.
set -uo pipefail
[ "$#" -ge 2 ] || exit 0
cd "$(git rev-parse --show-toplevel)" || exit 0

patterns="$(awk '
  /^on:/ { on = 1; next }
  on && /^[^ #]/ { on = 0 }
  on && /^  [a-z_]+:/ { event = $1; paths = 0; next }
  on && event == "pull_request:" && /^    paths:/ { paths = 1; next }
  paths && /^ *#/ { next }
  paths && /^      - / { sub(/^      - /, ""); gsub(/["\047]/, ""); sub(/ +#.*/, ""); print; next }
  { paths = 0 }
' ".github/workflows/$1" 2>/dev/null)"
[ -n "$patterns" ] || exit 0
changed="$(git -c core.quotePath=false diff --name-only --no-renames "$2...${3:-HEAD}" 2>/dev/null)" || exit 0

while IFS= read -r file; do
  [ -n "$file" ] || continue
  while IFS= read -r pattern; do
    case "$pattern" in
      *'/**') [[ "$file" != "${pattern%'**'}"* ]] || exit 0 ;;
      *[*?[]*) exit 0 ;;
      *) [ "$file" != "$pattern" ] || exit 0 ;;
    esac
  done <<<"$patterns"
done <<<"$changed"
exit 1
