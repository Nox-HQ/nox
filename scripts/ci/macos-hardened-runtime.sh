#!/usr/bin/env bash
# Signs a darwin/arm64 binary the way the release does, with a throwaway
# identity, and runs it (.github/workflows/macos-hardened-runtime.yml says why).
# Needs macOS. Publishes nothing and touches no keychain.
#
#   scripts/ci/macos-hardened-runtime.sh [BASE]   with BASE, only when a path
#                                                 the workflow watches changed
#
# On GitHub goreleaser comes from its action. Here the pinned release is
# fetched, and the build runs in a clone of HEAD so dist/ and `go mod tidy`
# stay out of the working tree.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

if [ -n "${1:-}" ] && ! scripts/ci/triggered.sh macos-hardened-runtime.yml "$1"; then
  echo "hardened runtime check skipped: nothing its workflow watches changed since $1"
  exit 0
fi
[ "$(uname -s)" = Darwin ] || die "needs macOS: the kernel is what kills the binary"

# A folder of our own holds a clone and a build, and goes when this ends.
tmp="${RUNNER_TEMP:-}"
if [ -z "$tmp" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
fi
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  command -v yq >/dev/null || brew install yq
  yq=yq
  goreleaser=goreleaser
else
  yq="$(fetch_tool yq "https://github.com/mikefarah/yq/releases/download/$YQ_VERSION/yq_darwin_$(host_arch)" "")"
  arch="$(host_arch)"
  [ "$arch" != amd64 ] || arch=x86_64
  goreleaser="$(fetch_tool goreleaser \
    "https://github.com/goreleaser/goreleaser/releases/download/$GORELEASER_VERSION/goreleaser_Darwin_$arch.tar.gz" \
    goreleaser)"
  git clone -q --no-hardlinks . "$tmp/src"
  cd "$tmp/src"
fi

# The sign block, entitlements included, is taken from the release config
# unchanged; notarization is dropped (it needs Apple's service and the real
# key), and so is everything that publishes.
"$yq" '{
  "version": .version,
  "project_name": "nox",
  "builds": [.builds[] | select(.id == "nox") | .goos = ["darwin"] | .goarch = ["arm64"]],
  "notarize": {"macos": [.notarize.macos[] | .enabled = true | del(.notarize)]},
  "archives": [{"formats": ["binary"]}],
  "checksum": {"disable": true},
  "release": {"disable": true},
  "changelog": {"disable": true}
}' .goreleaser.yaml >"$tmp/sign-only.yaml"
cat "$tmp/sign-only.yaml"

scripts/throwaway-signing-cert.sh "$tmp/throwaway.p12" throwaway

MACOS_SIGN_P12="$tmp/throwaway.p12" MACOS_SIGN_PASSWORD=throwaway \
  "$goreleaser" release --snapshot --clean --skip=before,sbom --config "$tmp/sign-only.yaml"

bins=(dist/*darwin_arm64*/nox)
[ -f "${bins[0]}" ] || {
  echo "::error::no darwin/arm64 binary in dist/"
  ls -R dist
  exit 1
}
scripts/macos-signed-smoke.sh "${bins[0]}"
