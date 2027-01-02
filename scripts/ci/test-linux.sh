#!/usr/bin/env bash
# The whole suite in a Linux container, against the committed tree (HEAD).
#
#   scripts/ci/test-linux.sh           plain
#   scripts/ci/test-linux.sh --race    as GitHub runs it (race and coverage)
#   ... [packages]                     default: ./...
#
# The image is linux/Dockerfile, its bases pinned by digest. The container runs
# as an unprivileged user with every capability dropped, on a copy of the tree,
# as a one-commit repository like GitHub's checkout. It has this machine's CPU
# architecture, so on Apple silicon it is arm64 and GitHub's runner is amd64.
#
# Module and build caches are kept in the volumes nox-ci-linux-mod and
# nox-ci-linux-build. Only run changes you trust: they share those caches.
#
# The container gets the same bytes from every host: git archive writes line
# endings as .gitattributes says and not as the host is set up. The fingerprint
# of what it unpacked is printed at the start and in the result line, so that the
# runs of two machines can be compared.
#
# NOX_CI_CPUS (default 4) and NOX_TEST_P (default 2) bound the load.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

# Git Bash on Windows would turn /tmp/home into a path of Windows.
export MSYS_NO_PATHCONV=1

mode=--plain
if [ "${1:-}" = "--race" ]; then
  mode=
  shift
fi
[ -z "$(git status --porcelain)" ] || echo "note: uncommitted changes are not tested; HEAD is"

# Everything the image is made from is in its tag, so a new pin builds a new one.
image="nox-ci-linux:$(sha256_of scripts/ci/linux/Dockerfile | cut -c1-16)-pnpm$PNPM_VERSION"
docker image inspect "$image" >/dev/null 2>&1 ||
  docker build -q -t "$image" --build-arg PNPM_VERSION="$PNPM_VERSION" scripts/ci/linux >/dev/null

name="nox-ci-linux-$(git rev-parse --short HEAD)-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

# The arguments reach test.sh as positional parameters of a fixed script, so
# none is parsed by a shell again.
git -c core.autocrlf=false -c core.eol=lf archive --format=tar HEAD | docker run --rm -i --name "$name" --init \
  --cpus "${NOX_CI_CPUS:-4}" --label "nox-ci.run=${NOX_CI_RUN:-}" \
  --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
  -e HOME=/tmp/home -e CI=true -e NOX_REQUIRE_PNPM=1 -e NOX_TEST_P="${NOX_TEST_P:-2}" \
  -e GOMAXPROCS="${GOMAXPROCS:-${NOX_CI_CPUS:-4}}" \
  -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
  -v nox-ci-linux-mod:/cache/mod -v nox-ci-linux-build:/cache/build \
  "$image" bash -euc '
    mkdir -p "$HOME" /tmp/src && cd /tmp/src && tar -xf -
    commit="$1"
    shift
    tested="$commit, $(scripts/ci/linux/fingerprint.sh .)"
    echo "test-linux: $tested"
    git init -q -b main
    git add -A
    git -c user.name=ci -c user.email=ci@localhost commit -q --no-gpg-sign -m ci
    status=0
    scripts/ci/test.sh "$@" || status=$?
    result=passed
    [ "$status" -eq 0 ] || result="failed (exit $status)"
    echo "test-linux: $result, $tested"
    exit "$status"
  ' bash "$(git rev-parse --short HEAD)" ${mode:+"$mode"} "$@"
