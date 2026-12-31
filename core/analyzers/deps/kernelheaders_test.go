package deps

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/vulnsource"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/image"
)

// A container runs on its host's kernel. An image with only the kernel's header
// files (golang:bookworm has linux-libc-dev) got every kernel advisory at full
// severity as soon as Debian released a fix (nox-hq/nox#1649).

const kernelDigest = "sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0"

// deb is a binary package of the given source, both at version 6.1.100-1.
func deb(name, source string) image.DebPackage {
	const v = "6.1.100-1"
	return image.DebPackage{Name: name, Version: v, Source: source, SourceVersion: v, Path: "var/lib/dpkg/status"}
}

func debImage(distro string, debs ...image.DebPackage) image.Contents {
	c := image.Contents{Distro: distro, Debs: debs}
	seen := map[string]bool{}
	for _, d := range debs {
		if !seen[d.Source] {
			seen[d.Source] = true
			c.Packages = append(c.Packages, image.Package{Name: d.Source, Version: d.SourceVersion, Ecosystem: distro, Path: d.Path})
		}
	}
	return c
}

func apkImage(apks ...image.APKPackage) image.Contents {
	c := image.Contents{Distro: "alpine:v3.24", Apks: apks}
	for _, p := range apks {
		c.Packages = append(c.Packages, image.Package{Name: p.Origin, Version: p.Version, Ecosystem: c.Distro, Path: "lib/apk/db/installed"})
	}
	return c
}

// kernelFinding scans a Dockerfile of FROM plus rest against contents, and
// returns the finding for pkg's advisory, which has a fix when fixed is set.
func kernelFinding(t *testing.T, contents image.Contents, pkg, fixed, rest string) findings.Finding {
	t.Helper()
	df := filepath.Join(t.TempDir(), "Dockerfile")
	if err := os.WriteFile(df, []byte("FROM base:1@"+kernelDigest+" AS base\n"+rest), 0o644); err != nil {
		t.Fatal(err)
	}
	events := []vulnsource.Event{{Introduced: "0"}}
	if fixed != "" {
		events = append(events, vulnsource.Event{Fixed: fixed})
	}
	wire, ok := osvEcosystem(contents.Distro)
	if !ok {
		t.Fatalf("no OSV ecosystem for %s", contents.Distro)
	}
	src := &stubSource{name: "stub", records: map[string][]vulnsource.Record{pkg: {{
		ID: "CVE-2099-1649", Summary: "use after free",
		Severity: []vulnsource.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []vulnsource.Affected{{
			Package: vulnsource.Package{Name: pkg, Ecosystem: wire},
			Ranges:  []vulnsource.Range{{Type: "ECOSYSTEM", Events: events}},
		}},
	}}}}
	imgs := &fakeImages{contents: map[string]image.Contents{"base:1@" + kernelDigest: contents}}
	_, fs, err := NewAnalyzer(WithSource(src), WithImages(imgs)).ScanArtifacts(context.Background(),
		[]discovery.Artifact{{Path: "Dockerfile", AbsPath: df, Type: discovery.Container}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs.Findings() {
		if f.RuleID == "VULN-001" && f.Metadata["package"] == pkg {
			return f
		}
	}
	t.Fatalf("no finding for %s: the report must stay in the report", pkg)
	return findings.Finding{}
}

// today is the same scan of an image whose binaries are not known, which the
// rule leaves alone: what nox 1.77.0 said, fingerprint included.
func today(t *testing.T, contents image.Contents, pkg, fixed string) findings.Finding {
	t.Helper()
	contents.Debs, contents.Apks = nil, nil
	return kernelFinding(t, contents, pkg, fixed, "")
}

func wantDemoted(t *testing.T, f findings.Finding) {
	t.Helper()
	if f.Severity != findings.SeverityInfo || f.Metadata["original_severity"] != string(findings.SeverityCritical) ||
		f.Metadata["severity_source"] != "kernel_headers_only" {
		t.Errorf("severity %s, original %q, source %q; want info, critical, kernel_headers_only",
			f.Severity, f.Metadata["original_severity"], f.Metadata["severity_source"])
	}
	if f.Metadata["severity_reason"] == "" || !strings.Contains(f.Message, "a container runs on its host's kernel") {
		t.Errorf("no reason: metadata %q, message %q", f.Metadata["severity_reason"], f.Message)
	}
}

func wantKept(t *testing.T, f, before findings.Finding) {
	t.Helper()
	if f.Severity != before.Severity || f.Metadata["severity_source"] != before.Metadata["severity_source"] ||
		f.Metadata["severity_reason"] != "" || strings.Contains(f.Message, "host's kernel") {
		t.Errorf("changed: severity %s (was %s), source %q, message %q",
			f.Severity, before.Severity, f.Metadata["severity_source"], f.Message)
	}
}

func TestKernelHeadersOnlyIsInfo(t *testing.T) {
	images := map[string]struct {
		contents image.Contents
		pkg      string
	}{
		"debian libc-dev": {debImage("debian:12", deb("linux-libc-dev", "linux")), "linux"},
		"debian headers, kbuild and cross": {debImage("debian:12", deb("linux-libc-dev", "linux"),
			deb("linux-headers-6.1.0-40-amd64", "linux"), deb("linux-kbuild-6.1", "linux"),
			deb("linux-libc-dev-arm64-cross", "cross-toolchain-base")), "linux"},
		"debian variant source": {debImage("debian:11", deb("linux-libc-dev", "linux-6.1")), "linux-6.1"},
		// libatm1 comes with iproute2, and is not a kernel.
		"beside linux-atm":  {debImage("debian:12", deb("linux-libc-dev", "linux"), deb("libatm1", "linux-atm")), "linux"},
		"ubuntu":            {debImage("ubuntu:24.04:LTS", deb("linux-libc-dev", "linux"), deb("linux-headers-6.8.0-40", "linux")), "linux"},
		"ubuntu hwe source": {debImage("ubuntu:22.04:LTS", deb("linux-headers-6.8.0-40-generic", "linux-hwe-6.8")), "linux-hwe-6.8"},
		"alpine": {apkImage(image.APKPackage{Name: "linux-headers", Version: "6.6-r0", Origin: "linux-headers"},
			image.APKPackage{Name: "linux-pam", Version: "1.6.0-r0", Origin: "linux-pam"}), "linux-headers"},
	}
	for name, im := range images {
		for _, fixed := range []string{"99.0-1", ""} {
			t.Run(name+" fixed="+fixed, func(t *testing.T) {
				f := kernelFinding(t, im.contents, im.pkg, fixed, "")
				before := today(t, im.contents, im.pkg, fixed)
				wantDemoted(t, f)
				if f.Fingerprint != before.Fingerprint {
					t.Errorf("fingerprint moved from %s to %s", before.Fingerprint, f.Fingerprint)
				}
				if f.Metadata["fixed_in"] != fixed {
					t.Errorf("fixed_in %q, want %q", f.Metadata["fixed_in"], fixed)
				}
			})
		}
	}
}

func TestKernelSeverityStays(t *testing.T) {
	libc := deb("linux-libc-dev", "linux")
	images := map[string]struct {
		contents image.Contents
		pkg      string
	}{
		"image built from the same source": {debImage("debian:12", libc, deb("linux-image-6.1.0-40-amd64", "linux")), "linux"},
		// Debian files the kernel itself under linux-signed-*, and the
		// advisories against linux.
		"signed image of another source": {debImage("debian:12", libc, deb("linux-image-amd64", "linux-signed-amd64")), "linux"},
		"ubuntu meta package":            {debImage("ubuntu:24.04:LTS", libc, deb("linux-image-generic", "linux-meta")), "linux"},
		"modules":                        {debImage("ubuntu:24.04:LTS", libc, deb("linux-modules-6.8.0-40-generic", "linux")), "linux"},
		"perf":                           {debImage("debian:12", libc, deb("linux-perf", "linux")), "linux"},
		"bpftool":                        {debImage("debian:12", libc, deb("bpftool", "linux")), "linux"},
		"a binary nox does not know":     {debImage("debian:12", libc, deb("linux-compiler-gcc-12-x86", "linux")), "linux"},
		"alpine with a kernel": {apkImage(image.APKPackage{Name: "linux-headers", Version: "6.6-r0", Origin: "linux-headers"},
			image.APKPackage{Name: "linux-virt", Version: "6.12-r0", Origin: "linux-virt"}), "linux-headers"},
		"alpine kernel advisory": {apkImage(image.APKPackage{Name: "linux-virt", Version: "6.12-r0", Origin: "linux-virt"}), "linux-virt"},
	}
	for name, im := range images {
		for _, fixed := range []string{"99.0-1", ""} {
			t.Run(name+" fixed="+fixed, func(t *testing.T) {
				wantKept(t, kernelFinding(t, im.contents, im.pkg, fixed, ""), today(t, im.contents, im.pkg, fixed))
			})
		}
	}
}

// Without the binaries nothing is known about what is installed: an rpm
// database, or a package list alone.
func TestKernelSeverityStaysWithoutBinaries(t *testing.T) {
	for _, distro := range []string{"debian:12", "almalinux:9"} {
		c := image.Contents{Distro: distro, Packages: []image.Package{{Name: "linux", Version: "6.1.100-1", Ecosystem: distro}}}
		f := kernelFinding(t, c, "linux", "99.0-1", "")
		if f.Severity != findings.SeverityCritical || f.Metadata["severity_source"] != "" {
			t.Errorf("%s: severity %s, source %q", distro, f.Severity, f.Metadata["severity_source"])
		}
	}
}

func TestKernelRuleLeavesOtherPackages(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"), deb("libc6", "glibc"))
	f := kernelFinding(t, c, "glibc", "99.0-1", "")
	if f.Severity != findings.SeverityCritical || f.Metadata["severity_source"] != "" {
		t.Errorf("glibc: severity %s, source %q", f.Severity, f.Metadata["severity_source"])
	}
}

// An advisory the distribution rates unimportant was info for that reason, and
// stays so.
func TestKernelRuleKeepsDistributionRating(t *testing.T) {
	meta := map[string]string{"severity_source": "distribution"}
	sev, note := demoteKernelHeaders(meta, "linux-libc-dev", findings.SeverityInfo)
	if sev != findings.SeverityInfo || note != "" || meta["severity_source"] != "distribution" {
		t.Errorf("sev %s, note %q, meta %v", sev, note, meta)
	}
}

// A kernel the Dockerfile adds itself is in the built image and not in the base
// image's package list. Where a step may add one, or nox cannot tell, the
// severity stays.
func TestKernelSeverityStaysWhenTheBuildMayAddAKernel(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	before := today(t, c, "linux", "99.0-1")
	for name, rest := range map[string]string{
		"install":            "RUN apt-get update && apt-get install -y linux-image-amd64\n",
		"apt":                "RUN apt install -y linux-generic\n",
		"pinned":             "RUN apt-get install -y linux-image-amd64=6.1.200-1\n",
		"release suffix":     "RUN apt-get install -y linux-image-amd64/bookworm-backports\n",
		"variable":           "ARG KERNEL\nRUN apt-get install -y $KERNEL\n",
		"glob":               "RUN apt-get install -y 'linux-*'\n",
		"deb file":           "RUN apt-get install -y ./kernel.deb\n",
		"dpkg -i":            "RUN dpkg -i /tmp/kernel.deb\n",
		"xargs":              "RUN cat pkgs | xargs apt-get install -y\n",
		"aptitude":           "RUN aptitude install -y linux-image-amd64\n",
		"satisfy":            "RUN apt-get satisfy -y 'linux-image-amd64'\n",
		"inside sh -c":       "RUN sh -c 'apt-get update && apt-get install -y linux-image-amd64'\n",
		"a later stage":      "FROM base\nRUN apt-get install -y linux-image-amd64\n",
		"heredoc":            "RUN <<EOF\nset -e\napt-get install -y linux-image-amd64\nEOF\n",
		"apk in another one": "FROM base\nRUN apk add linux-virt\n",
	} {
		t.Run(name, func(t *testing.T) {
			wantKept(t, kernelFinding(t, c, "linux", "99.0-1", rest), before)
		})
	}
}

func TestKernelHeadersOnlyWithStepsThatAddNoKernel(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	for name, rest := range map[string]string{
		"upgrade":      "RUN apt-get update && apt-get upgrade -y && apt-get dist-upgrade -y\n",
		"tools":        "RUN apt-get install -y --no-install-recommends jq libnss-wrapper python3\n",
		"headers":      "RUN apt-get install -y linux-headers-amd64 linux-libc-dev\n",
		"download":     "RUN curl -L https://example.com/tool-linux-amd64.tar.gz | tar xz\nENV GOOS=linux\n",
		"a later step": "FROM base\nRUN apt-get install -y jq\n",
	} {
		t.Run(name, func(t *testing.T) {
			wantDemoted(t, kernelFinding(t, c, "linux", "99.0-1", rest))
		})
	}
}

// A pin moves the headers to another version than the one the binaries were
// read at: nothing is claimed about that one.
func TestKernelSeverityStaysWhenAPinMovedIt(t *testing.T) {
	c := debImage("debian:12", deb("linux-libc-dev", "linux"))
	f := kernelFinding(t, c, "linux", "99.0-1", "RUN apt-get install -y linux-libc-dev=6.1.150-1\n")
	if f.Metadata["version"] != "6.1.150-1" {
		t.Fatalf("version %q, the pin was not applied", f.Metadata["version"])
	}
	if f.Severity != findings.SeverityCritical || f.Metadata["severity_source"] != "" {
		t.Errorf("severity %s, source %q", f.Severity, f.Metadata["severity_source"])
	}
}
