#!/usr/bin/env bash
# Can the change between BASE and HEAD behave differently on Windows?
#
#   scripts/ci/windows-relevant.sh BASE HEAD
#
# Exit 0: it can, so wait for the Windows run before merging. Exit 1: surely
# not. Anything this cannot tell is 0, including a missing argument or a commit
# git does not know.
set -uo pipefail

yes() {
  echo "windows-relevant: $*"
  exit 0
}

[ "$#" -eq 2 ] || yes "usage: $0 BASE HEAD"
cd "$(git rev-parse --show-toplevel)" || yes "not in a repository"
base="$1" head="$2"
list="$(mktemp)" || yes "cannot make a temporary file"
trap 'rm -f "$list"' EXIT
git diff --name-status -M -z "$base...$head" >"$list" 2>/dev/null || yes "git cannot compare $base and $head"

# In changed Go lines, three questions. Names are asked of the code alone, with
# strings and comments taken out: `os.system` in a sample is data. Imports are
# asked of the whole line. Line endings are asked of the whole line too, outside
# tests: a literal in a test is the same bytes everywhere.
names='(^|[^A-Za-z0-9_])(os|filepath|path|exec|syscall|signal|user|ioutil|runtime)\.'
names+='|(^|[^A-Za-z0-9_])fs\.(FS|File|FileInfo|DirEntry|WalkDir|ReadDir|ReadFile|Stat|Sub|Glob|Skip|ValidPath)'
names+='|[Ss]ymlink|[Cc]hmod|FileMode|[Pp]erm|0o[0-7]{3}|(^|[^A-Za-z0-9_.])0[0-7]{3}($|[^0-9])'
imports='^[[:space:]]*(import[[:space:]]+)?([A-Za-z_.]+[[:space:]]+)?"(os|os/[a-z]+|path|path/filepath|syscall|io/fs|io/ioutil|runtime)"'
endings='\\r|CRLF|crlf|[Ll]ine[Ee]nding|["'\''`]\\n["'\''`]'

# code_only drops string and rune literals, then line comments, from stdin.
code_only() {
  # shellcheck disable=SC2016 # the backticks are Go raw string quotes
  sed -E -e 's/"([^"\\]|\\.)*"|'\''([^'\''\\]|\\.)'\''|`[^`]*`/""/g' -e 's#//.*##'
}
tag='^(//go:build|// \+build)'

# has_tag REV PATH: the file has a build tag at that commit.
has_tag() {
  local content
  content="$(git show "$1:$2" 2>/dev/null)" || return 1
  grep -qE "$tag" <<<"$content"
}

check() {
  local status="$1" file="$2" old="$3"
  case "${file##*/}" in
    *_windows*) yes "$file" ;;
    go.mod | go.sum | go.work | go.work.sum | .gitattributes) yes "$file" ;;
  esac
  case "$file" in
    .github/* | scripts/ci/*) yes "$file" ;;
    testdata/* | */testdata/*)
      case "$status" in
        M | D) return ;;
        *) yes "new or renamed testdata: $file" ;;
      esac
      ;;
    *.go) ;;
    *.md | docs/* | wiki/* | LICENSE | *.png | *.jpg | *.jpeg | *.gif | *.svg) return ;;
    *) yes "$file is not a kind known to be the same everywhere" ;;
  esac
  case "${file##*/}" in
    *_unix.go | *_linux.go | *_darwin.go | *_bsd.go | *_posix.go | *_other.go | *_notwindows.go | \
      *_unix_test.go | *_linux_test.go | *_darwin_test.go | *_bsd_test.go | *_posix_test.go | *_other_test.go | *_notwindows_test.go)
      yes "$file is for one platform"
      ;;
  esac
  if has_tag "$head" "$file" || has_tag "$base" "${old:-$file}"; then
    yes "$file has a build tag"
  fi
  local lines
  # Only lines after the first hunk header: those are content.
  lines="$(git diff -U0 -M "$base...$head" -- "$file" ${old:+"$old"} 2>/dev/null |
    awk '/^diff /{body = 0} /^@@/{body = 1; next} body && /^[+-]/{print substr($0, 2)}')" || yes "cannot read the diff of $file"
  local code
  code="$(code_only <<<"$lines")" || yes "cannot read the diff of $file"
  if grep -qE -- "$names" <<<"$code" || grep -qE -- "$imports" <<<"$lines"; then
    yes "$file changes lines about files or processes"
  fi
  case "$file" in
    *_test.go) ;;
    *) if grep -qE -- "$endings" <<<"$lines"; then yes "$file changes lines about line endings"; fi ;;
  esac
}

while IFS= read -r -d '' status; do
  old=""
  case "$status" in
    R* | C*) IFS= read -r -d '' old || yes "cannot read the list of changes" ;;
  esac
  IFS= read -r -d '' file || yes "cannot read the list of changes"
  case "$status" in
    R* | C*)
      # Either name may be what makes a rename matter.
      case "${old##*/}" in *_windows*) yes "$old" ;; esac
      ;;
  esac
  check "${status:0:1}" "$file" "$old"
done <"$list"

echo "windows-relevant: nothing changed that can differ on Windows"
exit 1
