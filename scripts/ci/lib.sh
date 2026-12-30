# shellcheck shell=bash
# Sourced by the scripts here; not a check itself. Moves to the repository this
# directory belongs to, reads the version pins and fetches pinned tools.
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2
# shellcheck source=scripts/ci/versions.env
. scripts/ci/versions.env

die() {
  echo "$*" >&2
  exit 2
}

host_os() { uname -s | tr '[:upper:]' '[:lower:]'; }
host_arch() {
  case "$(uname -m)" in
    arm64 | aarch64) echo arm64 ;;
    x86_64 | amd64) echo amd64 ;;
    *) uname -m ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# fetch_tool NAME URL MEMBER: downloads once into the cache, checks the pin
# SHA256_<name>_<os>_<arch> and prints the path of the executable. MEMBER is
# its path inside a .tar.gz, or empty when the download is the executable.
fetch_tool() {
  local name="$1" url="$2" member="$3"
  local os arch
  os="$(host_os)"
  arch="$(host_arch)"
  local pin="SHA256_${name//-/_}_${os}_$arch"
  local want="${!pin:-}"
  [ -n "$want" ] || die "no pin $pin in scripts/ci/versions.env"
  local dir="${NOX_CI_CACHE:-$HOME/.cache/nox-ci}/$name-$want"
  if [ ! -x "$dir/$name" ]; then
    local tmp
    tmp="$(mktemp -d)" || die "mktemp failed"
    curl -fsSL --retry 3 -o "$tmp/download" "$url" || die "could not download $url"
    [ "$(sha256_of "$tmp/download")" = "$want" ] || die "$url does not match $pin"
    mkdir -p "$dir" "$tmp/x" || die "cannot write $dir"
    if [ -n "$member" ]; then
      tar -xzf "$tmp/download" -C "$tmp/x" "$member" || die "$member is not in $url"
      mv "$tmp/x/$member" "$dir/$name"
    else
      mv "$tmp/download" "$dir/$name"
    fi
    chmod +x "$dir/$name"
    rm -rf "$tmp"
  fi
  echo "$dir/$name"
}
