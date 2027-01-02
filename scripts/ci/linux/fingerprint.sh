#!/usr/bin/env bash
# One line for the files below a folder: how many, and a SHA-256 over all of them. Two
# machines that print the same tested the same bytes.
#
#   scripts/ci/linux/fingerprint.sh DIR
#
# It is the SHA-256 of a list sorted by path, a line per file: the SHA-256 of its
# content, 1 if it is executable or 0, and the path. Of a link: "link", the SHA-256 of
# where it points, and the path. test-linux.sh runs it in the container.
set -euo pipefail
export LC_ALL=C
cd "$1"

list() {
  find . -type f -perm -100 -exec printf 'exec  %s\n' {} +
  find . -type f -exec sha256sum {} +
  find . -type l | while IFS= read -r link; do
    printf 'link:%s  %s\n' "$(printf %s "$(readlink "$link")" | sha256sum | cut -d' ' -f1)" "$link"
  done
}

# The path starts after the two blanks and "./".
manifest="$(list | awk '
  { value = $1; path = substr($0, index($0, "  ") + 4) }
  value == "exec" { runs[path] = 1; next }
  sub(/^link:/, "link ", value) { print path "\t" value; next }
  { print path "\t" value " " (path in runs ? 1 : 0) }
' | sort | awk -F'\t' '{ print $2 " " $1 }')"
echo "$(wc -l <<<"$manifest" | tr -d ' ') files, fingerprint $(sha256sum <<<"$manifest" | cut -d' ' -f1)"
