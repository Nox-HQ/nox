#!/usr/bin/env bash
# Runs a signed darwin nox binary the way a user does, on a repository that
# makes it parse with tree-sitter, and fails unless the scan completes.
#
# v1.71.0 and v1.72.0 shipped darwin binaries that the kernel SIGKILLed
# (Code Signature Invalid) on their first tree-sitter parse: the hardened
# runtime refuses to execute the memory wazero's compiler writes, and the
# binaries carried no entitlement allowing it (#1317). Every signature check
# passed on them, because none of them ran the binary.
#
# The binary must be signed with the hardened runtime: without it the kernel
# allows the same pages and this check would pass on the broken signature.
#
# Usage: macos-signed-smoke.sh BINARY
set -euo pipefail

bin=${1:?usage: macos-signed-smoke.sh BINARY}
[ -f "$bin" ] || { echo "::error::no such binary: $bin"; exit 2; }
# The scan runs from inside the test repository, so a relative path would not
# resolve there.
bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")
[ "$(uname -s)" = Darwin ] || { echo "::error::needs macOS: the kernel is what kills the binary"; exit 2; }

info=$(codesign -dvv "$bin" 2>&1) || { echo "$info"; echo "::error file=$bin::not signed"; exit 1; }
grep -E '^(Authority|CodeDirectory)' <<<"$info" || true
if ! grep -q 'flags=.*runtime' <<<"$info"; then
  echo "::error file=$bin::hardened runtime is off, so this run proves nothing about the release signature"
  exit 1
fi
echo "entitlements:"
codesign -d --entitlements - --xml "$bin" 2>/dev/null | plutil -p - 2>/dev/null || echo "  (none)"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/repo" "$work/home"
printf 'import os\nprint(os.getcwd())\n' > "$work/repo/main.py"
git -C "$work/repo" init -q
git -C "$work/repo" add main.py
git -C "$work/repo" -c user.name=smoke -c user.email=smoke@invalid commit -qm smoke

set +e
(cd "$work/repo" && HOME="$work/home" "$bin" scan --offline . >"$work/out.txt" 2>&1)
rc=$?
set -e
tail -n 5 "$work/out.txt"
# 0 is a clean scan and 1 a scan that reported findings: both completed. 2 is
# a scan that could not run, and above 128 the process died on a signal.
if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
  if [ "$rc" -gt 128 ]; then
    echo "::error file=$bin::killed by signal $((rc - 128)) scanning a one-file Python repository (exit $rc); a SIGKILL here is the hardened runtime refusing wazero's compiled code (#1317)"
  else
    echo "::error file=$bin::scan of a one-file Python repository exited $rc"
  fi
  exit 1
fi
echo "ok: $bin scanned a one-file Python repository under the hardened runtime"
