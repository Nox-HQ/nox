# Build outside the hook. The resulting image identity, not this recipe alone,
# must be reviewed and pinned in execution requirements.
FROM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff

# The Go suite exercises Python reporting, shell/JQ actions and the npm wrapper.
# Record resolved distro versions; consumers pin the finished image identity.
# The base image trails Debian security updates (pam, zlib, libzstd, ...), so
# apply them before installing: the published image must not carry advisories
# whose fixes were already available when it was built.
#
# libexpat1 is pinned to the bookworm-security fix for DEBIAN-CVE-2026-113351
# (2.5.0-1+deb12u6, published 2026-12-19): no golang:1.26.12-bookworm digest
# carries it yet (the rebuilt d82c8c8... still ships deb12u5). --only-upgrade
# installs nothing new, and the exact version fails the build rather than
# shipping anything older. Drop the pin when the base image carries the fix,
# and before Debian supersedes deb12u6, which would make this version
# unavailable and fail the build.
RUN apt-get update && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6 \
    && apt-get install -y --no-install-recommends python3 nodejs jq libnss-wrapper \
    && dpkg -L libnss-wrapper | awk '/\/libnss_wrapper.so$/ { print; exit }' > /opt/warden-nss-wrapper-path \
    && test -s /opt/warden-nss-wrapper-path \
    && dpkg-query -W > /opt/warden-distro-packages.txt \
    && rm -rf /var/lib/apt/lists/*

ENV GOTOOLCHAIN=local CGO_ENABLED=1 GOPATH=/opt/go GOMODCACHE=/opt/go/pkg/mod
ENV PATH=/opt/go/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

LABEL maintainer="klarlabs-studio" \
      org.opencontainers.image.source="https://github.com/klarlabs-studio/warden"

# The test contract runs as uid/gid 10001 (CI passes --user 10001:10001), so
# the image defaults to that identity too, and the baked GOPATH (tools and the
# offline module cache) is created by it rather than chowned afterwards, which
# would copy the whole cache into a second layer. Module files stay
# world-readable, so local Warden, which runs as the host UID, reads them as
# before. Build caches are discarded so no uid-owned cache ships in the image.
RUN install -d -o 10001 -g 10001 /opt/go /opt/warden-dependencies /workspace
COPY --chown=0:0 --chmod=0755 .github/warden/linux-test/run.sh /usr/local/bin/warden-linux-test
USER 10001:10001

RUN HOME=/tmp/warden-build go install go.klarlabs.de/coverctl@v1.20.0 \
    && rm -rf /tmp/warden-build

WORKDIR /opt/warden-dependencies
COPY --chown=10001:10001 go.mod go.sum ./
RUN HOME=/tmp/warden-build go mod download && HOME=/tmp/warden-build go mod verify \
    && rm -rf /tmp/warden-build

ENV GOPROXY=off GOSUMDB=off GOFLAGS=-mod=readonly
WORKDIR /workspace

# A one-shot test runner has no long-lived service to probe; the meaningful
# liveness signal is that the pinned toolchain still starts offline.
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=1 \
    CMD ["go", "env", "GOVERSION"]
