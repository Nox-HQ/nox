package deps

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/vulnsource"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/image"
)

// nox-hq/nox#1305: findings for a Dockerfile's image came from the base image
// alone. warden's linux-test image pins libexpat1 to the deb12u6 fix, and nox
// went on reporting the deb12u5 advisories of golang:1.26.12-bookworm.
//
// These tests read the image through the real image.Client, from a blob cache
// seeded with an image whose dpkg status is the real golang:1.26.12-bookworm
// entries (sha256:3b99e9aa…, read 2026-12-19), so they run against the code
// before the fix as well as after it.

const bookwormRelease = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\n"

// golangBookwormStatus is golang:1.26.12-bookworm's var/lib/dpkg/status, cut
// to the entries these tests use.
const golangBookwormStatus = `Package: bsdutils
Status: install ok installed
Architecture: amd64
Source: util-linux (2.38.1-5+deb12u3)
Version: 1:2.38.1-5+deb12u3

Package: cpp
Status: install ok installed
Architecture: amd64
Source: gcc-defaults (1.203)
Version: 4:12.2.0-3

Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.36-9+deb12u14

Package: libexpat1
Status: install ok installed
Architecture: amd64
Source: expat
Version: 2.5.0-1+deb12u5
`

// libexpat1Dev is not in golang:bookworm; it is added where a test needs a
// source package installed as two binaries.
const libexpat1Dev = `
Package: libexpat1-dev
Status: install ok installed
Architecture: amd64
Source: expat
Version: 2.5.0-1+deb12u5
`

// seedImage writes a one-layer image holding files into an image cache, and
// returns its manifest digest.
func seedImage(t testing.TB, cache string, files map[string]string) string {
	t.Helper()
	put := func(b []byte) string {
		sum := sha256.Sum256(b)
		h := hex.EncodeToString(sum[:])
		dir := filepath.Join(cache, "blobs", "sha256")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, h), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + h
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	layer := buf.Bytes()
	cfg := put([]byte(`{"architecture":"amd64","os":"linux"}`))
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg, "size": 37},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": put(layer), "size": len(layer)}},
	})
	return put(manifest)
}

var reFromDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}`)

// pinTreeCtx writes a fixture Dockerfile with its FROM digest replaced by
// digest, the seeded image's, and a build context beside it: a name ending
// in "/" is made a directory, one ending in "@" a link to a regular file,
// any other a regular file.
func pinTreeCtx(t testing.TB, dockerfile []byte, digest string, ctx []string) []discovery.Artifact {
	t.Helper()
	dir := t.TempDir()
	for _, name := range ctx {
		if link, ok := strings.CutSuffix(name, "@"); ok {
			// a link to a regular file beside it
			target := filepath.Join(dir, link+".target")
			if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		p := filepath.Join(dir, filepath.FromSlash(strings.TrimSuffix(name, "/")))
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(filepath.Join(p, "apt-get"), 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	df := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(df, reFromDigest.ReplaceAll(dockerfile, []byte("@"+digest)), 0o600); err != nil {
		t.Fatal(err)
	}
	return []discovery.Artifact{{Path: "Dockerfile", AbsPath: df, Type: discovery.Container}}
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "dockerfiles", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// versionedSource answers like OSV: a record for a package only at the
// versions it affects.
type versionedSource struct {
	records map[string][]vulnsource.Record // by name@version
}

func (s *versionedSource) Name() string { return "versioned-stub" }

func (s *versionedSource) Lookup(_ context.Context, qs []vulnsource.Query) (map[int][]vulnsource.Record, error) {
	out := map[int][]vulnsource.Record{}
	for i, q := range qs {
		if recs, ok := s.records[q.Name+"@"+q.Version]; ok {
			out[i] = recs
		}
	}
	return out, nil
}

func debianRecord(id, pkg, fixed string) vulnsource.Record {
	return vulnsource.Record{ID: id, Summary: id,
		Severity: []vulnsource.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []vulnsource.Affected{{
			Package: vulnsource.Package{Name: pkg, Ecosystem: "Debian:12"},
			Ranges:  []vulnsource.Range{{Type: "ECOSYSTEM", Events: []vulnsource.Event{{Introduced: "0"}, {Fixed: fixed}}}},
		}},
	}
}

// expatSource: DEBIAN-CVE-2026-113351 is fixed in deb12u6 (warden#458);
// DEBIAN-CVE-2099-0001 stands for one fixed only later, so it affects the pin
// too; glibc's affects the base image's glibc, which nothing pins.
func expatSource() *versionedSource {
	fixedByPin := debianRecord("DEBIAN-CVE-2026-113351", "expat", "2.5.0-1+deb12u6")
	later := debianRecord("DEBIAN-CVE-2099-0001", "expat", "2.5.0-1+deb12u7")
	glibc := debianRecord("DEBIAN-CVE-2099-0002", "glibc", "2.36-9+deb12u15")
	return &versionedSource{records: map[string][]vulnsource.Record{
		"expat@2.5.0-1+deb12u5": {fixedByPin, later},
		"expat@2.5.0-1+deb12u6": {later},
		"glibc@2.36-9+deb12u14": {glibc},
	}}
}

type scanResult struct {
	inv   *PackageInventory
	vulns map[string]findings.Finding // by vuln_id
	deg   *degrade.Degradations
	all   []findings.Finding // every VULN-001, in order
}

func scanPinned(t testing.TB, dockerfile []byte, status string) scanResult {
	t.Helper()
	return scanPinnedCtx(t, dockerfile, status, nil)
}

// scanPinnedCtx is scanPinned with a build context (pinTreeCtx).
func scanPinnedCtx(t testing.TB, dockerfile []byte, status string, ctx []string) scanResult {
	t.Helper()
	cache := t.TempDir()
	digest := seedImage(t, cache, map[string]string{"etc/os-release": bookwormRelease, "var/lib/dpkg/status": status})
	deg := &degrade.Degradations{}
	a := NewAnalyzer(WithSource(expatSource()), WithDegradations(deg),
		WithImages(&image.Client{CacheDir: cache, Offline: true}))
	inv, fs, err := a.ScanArtifacts(context.Background(), pinTreeCtx(t, dockerfile, digest, ctx))
	if err != nil {
		t.Fatal(err)
	}
	r := scanResult{inv: inv, vulns: map[string]findings.Finding{}, deg: deg}
	for _, f := range fs.Findings() {
		if f.RuleID == "VULN-001" {
			r.vulns[f.Metadata["vuln_id"]] = f
			r.all = append(r.all, f)
		}
	}
	return r
}

func hasPackage(inv *PackageInventory, name, version string) bool {
	for _, p := range inv.Packages() {
		if p.Name == name && p.Version == version {
			return true
		}
	}
	return false
}

// warden#458's Dockerfile pins libexpat1 to deb12u6 with --only-upgrade. The
// built image has expat at deb12u6: the advisory that fixes is gone, the one
// it does not fix is reported against the pin, at the pin's line, with the pin
// to raise as the remedy.
func TestDockerfilePinReplacesTheBaseImageVersion(t *testing.T) {
	r := scanPinned(t, fixture(t, "warden-linux-test-pin.Dockerfile"), golangBookwormStatus)

	if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
		t.Errorf("DEBIAN-CVE-2026-113351 is fixed by the pinned libexpat1=2.5.0-1+deb12u6, yet reported: %s", f.Message)
	}
	if hasPackage(r.inv, "expat", "2.5.0-1+deb12u5") || !hasPackage(r.inv, "expat", "2.5.0-1+deb12u6") {
		t.Errorf("inventory should hold expat at the pin (deb12u6) and not the base's deb12u5: %v", r.inv.Packages())
	}

	later, ok := r.vulns["DEBIAN-CVE-2099-0001"]
	if !ok {
		t.Fatal("an advisory the pin does not fix must still be reported")
	}
	if later.Metadata["version"] != "2.5.0-1+deb12u6" || later.Location.StartLine != 19 ||
		later.Metadata["version_source"] != "dockerfile_pin" || later.Metadata["pinned_package"] != "libexpat1=2.5.0-1+deb12u6" ||
		later.Metadata["base_image_version"] != "2.5.0-1+deb12u5" {
		t.Errorf("finding against the pin: version %q line %d meta %v", later.Metadata["version"], later.Location.StartLine, later.Metadata)
	}
	if !strings.Contains(later.Metadata["remediation_note"], "Raise that pin") {
		t.Errorf("remedy should be the pin at line 19, got %q", later.Metadata["remediation_note"])
	}
	if !strings.Contains(later.Message, "libexpat1=2.5.0-1+deb12u6 at line 19") {
		t.Errorf("message should say where the version came from: %s", later.Message)
	}
	// The pin comes after the RUN's apt-get upgrade, so the upgrade cannot have
	// moved it on: apt installs exactly the pinned version or fails the build.
	if later.Metadata["image_changed_at_lines"] != "" {
		t.Errorf("the pinned version is exact, but the finding says it may have changed at %s", later.Metadata["image_changed_at_lines"])
	}
}

// warden's main Dockerfile upgrades with no versions named. What that leaves
// depends on the archive on the day of the build, so nox does not guess: the
// base image's advisories are still reported, each saying the build may have
// changed it, and the scan says which steps it could not see.
func TestUnpinnedUpgradeIsReportedNotGuessed(t *testing.T) {
	r := scanPinned(t, fixture(t, "warden-linux-test-upgrade.Dockerfile"), golangBookwormStatus)

	f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
	if !ok {
		t.Fatal("an unpinned apt-get upgrade must not be taken as fixing anything")
	}
	if f.Metadata["version"] != "2.5.0-1+deb12u5" || f.Location.StartLine != 3 {
		t.Errorf("base image version %q at line %d, want deb12u5 at the FROM line 3", f.Metadata["version"], f.Location.StartLine)
	}
	if f.Metadata["image_changed_at_lines"] != "10" || !strings.Contains(f.Message, "line 10 (apt-get upgrade)") ||
		!strings.Contains(f.Message, "nox reads the base image, not the built one") {
		t.Errorf("the finding should name the upgrade at line 10: lines %q, message %s", f.Metadata["image_changed_at_lines"], f.Message)
	}
	if !degradationMentions(r.deg, "line 10: apt-get upgrade", "line 11: apt-get install python3 nodejs jq libnss-wrapper", "NOT checked") {
		t.Errorf("the scan should record the steps it could not see; got %v", r.deg.Items())
	}
	for _, d := range r.deg.Items() {
		if !d.Advisory {
			t.Errorf("a step nox cannot see is advisory, not a failed scan: %v", d)
		}
	}

	// The note is for the reader, not the fingerprint: a baseline or VEX entry
	// written for this finding before the note existed still matches it.
	plain := scanPinned(t, []byte("#\n#\nFROM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff\n"), golangBookwormStatus)
	if g, w := f.Fingerprint, plain.vulns["DEBIAN-CVE-2026-113351"].Fingerprint; g != w {
		t.Errorf("the note moved the fingerprint: %s, without the RUN step %s", g, w)
	}
}

// One source package, two installed binaries: --only-upgrade libexpat1 leaves
// libexpat1-dev, and the expat it carries, at deb12u5.
func TestPinLeavesTheSourcesOtherBinariesWhereTheyWere(t *testing.T) {
	r := scanPinned(t, fixture(t, "warden-linux-test-pin.Dockerfile"), golangBookwormStatus+libexpat1Dev)
	if _, ok := r.vulns["DEBIAN-CVE-2026-113351"]; !ok {
		t.Error("libexpat1-dev still carries expat deb12u5; its advisory must be reported")
	}
	if !hasPackage(r.inv, "expat", "2.5.0-1+deb12u5") || !hasPackage(r.inv, "expat", "2.5.0-1+deb12u6") {
		t.Errorf("both expat versions are installed: %v", r.inv.Packages())
	}
}

// A pin written in a stage built FROM another stage changes a copy of the
// image; the stage it is built on may ship as it was, so the base is checked
// as it is.
func TestPinInADerivedStageLeavesTheBaseStage(t *testing.T) {
	df := []byte("FROM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS base\n" +
		"FROM base AS patched\n" +
		"RUN apt-get install -y --only-upgrade libexpat1=2.5.0-1+deb12u6\n")
	r := scanPinned(t, df, golangBookwormStatus)
	if _, ok := r.vulns["DEBIAN-CVE-2026-113351"]; !ok {
		t.Error("the base stage's expat is unchanged and must be reported")
	}
}

// A pin nox cannot apply says so: a package the base image does not have (no
// source package to check it under), and a binary whose version does not
// follow from its source's (cpp 4:12.2.0-3 from gcc-defaults 1.203).
func TestPinsThatCannotBeAppliedAreRecorded(t *testing.T) {
	df := []byte("FROM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff\n" +
		"RUN apt-get install -y --no-install-recommends \\\n" +
		"    curl=7.88.1-10+deb12u14 \\\n" +
		"    cpp=4:12.2.0-4 \\\n" +
		"    bsdutils=1:2.38.1-5+deb12u4\n")
	r := scanPinned(t, df, golangBookwormStatus)
	if !degradationMentions(r.deg, "the build pins packages the image does not have (line 3 installs curl=7.88.1-10+deb12u14)", "NOT checked") {
		t.Errorf("a pinned package the base lacks is not checked, and must say so: %v", r.deg.Items())
	}
	if !degradationMentions(r.deg, "line 4 pins cpp=4:12.2.0-4", "gcc-defaults") {
		t.Errorf("a pin whose source version cannot be derived must say so: %v", r.deg.Items())
	}
	// bsdutils carries an epoch its source does not: util-linux moves to
	// 2.38.1-5+deb12u4.
	if !hasPackage(r.inv, "util-linux", "2.38.1-5+deb12u4") || hasPackage(r.inv, "util-linux", "2.38.1-5+deb12u3") {
		t.Errorf("util-linux should follow the bsdutils pin: %v", r.inv.Packages())
	}
}

const (
	golangFrom = "FROM docker.io/library/golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff\n"
	expatPin   = "apt-get install -y --no-install-recommends --only-upgrade libexpat1=2.5.0-1+deb12u6"
)

// A pin counts only where apt's failure fails the build. In each of these the
// RUN step succeeds whether the install did or not, so the image may still
// hold deb12u5: reading the pin as an install was a silent all-clear (review
// of #1322). Each is reported at the base image's version and says why.
func TestPinWhoseFailureDoesNotFailTheBuildIsNotTrusted(t *testing.T) {
	cases := map[string]string{
		"or before":         "RUN true || " + expatPin + "\n",
		"or true after":     "RUN " + expatPin + " || true\n",
		"or colon after":    "RUN " + expatPin + " || :\n",
		"semicolon, no -e":  "RUN " + expatPin + "; rm -rf /var/lib/apt/lists/*\n",
		"heredoc, echo":     "RUN <<EOF\n" + expatPin + "\necho done\nEOF\n",
		"subshell, exit 0":  "RUN (" + expatPin + "; exit 0)\n",
		"backgrounded":      "RUN " + expatPin + " &\n",
		"piped":             "RUN " + expatPin + " | tee /tmp/apt.log\n",
		"if condition":      "RUN if " + expatPin + "; then echo ok; fi\n",
		"negated":           "RUN ! " + expatPin + "\n",
		"brace group":       "RUN { " + expatPin + "; true; }\n",
		"and then or":       "RUN " + expatPin + " && echo ok || echo failed\n",
		"set -e turned off": "RUN set -e; set +e; " + expatPin + "; true\n",
		"in a for loop":     "RUN for p in libexpat1; do " + expatPin + "; done\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			f, ok := r.vulns["DEBIAN-CVE-2026-113351"]
			if !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Fatalf("the pin was trusted: DEBIAN-CVE-2026-113351 reported=%v version=%q", ok, f.Metadata["version"])
			}
			if f.Metadata["image_changed_at_lines"] == "" || !strings.Contains(f.Message, "pinned, in a command whose failure does not fail the build") {
				t.Errorf("the finding should say the pin may not have applied: %s", f.Message)
			}
			if !degradationMentions(r.deg, "libexpat1 pinned, in a command whose failure does not fail the build") {
				t.Errorf("the scan should record the untrusted pin: %v", r.deg.Items())
			}
		})
	}
}

// Where the failure does fail the build, the pin holds: errexit from set -e,
// SHELL or the heredoc's shell; the last list of the step; redirections;
// RUN --mount (a cache mount is the usual apt pattern).
func TestPinWhoseFailureFailsTheBuildIsTrusted(t *testing.T) {
	cases := map[string]string{
		"and chain, last list":  "RUN apt-get update && " + expatPin + " && rm -rf /var/lib/apt/lists/*\n",
		"set -e, then ;":        "RUN set -eux; " + expatPin + "; rm -rf /var/lib/apt/lists/*\n",
		"set -o errexit":        "RUN set -o errexit; " + expatPin + "; true\n",
		"SHELL with -e":         "SHELL [\"/bin/bash\", \"-eo\", \"pipefail\", \"-c\"]\nRUN " + expatPin + "; rm -rf /var/lib/apt/lists/*\n",
		"heredoc with set -e":   "RUN <<EOF\nset -e\n" + expatPin + "\necho done\nEOF\n",
		"bash -e heredoc":       "RUN bash -e <<EOF\n" + expatPin + "\necho done\nEOF\n",
		"redirected":            "RUN " + expatPin + " >/dev/null 2>&1 && echo ok\n",
		"cache mount":           "RUN --mount=type=cache,target=/var/cache/apt,sharing=locked " + expatPin + "\n",
		"exec form":             `RUN ["apt-get", "install", "-y", "--only-upgrade", "libexpat1=2.5.0-1+deb12u6"]` + "\n",
		"or in an earlier list": "RUN apt-get update || true\nRUN " + expatPin + "\n",
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
				t.Errorf("the pin's failure fails the build, so deb12u6 is what ships; still reported: %s", f.Message)
			}
			// Nothing else is read into the step: not the redirections
			// (>/dev/null, 2>&1), not the RUN flags, not the heredoc line.
			for _, d := range r.deg.Items() {
				if strings.Contains(d.Detail, "apt-get install") || strings.Contains(d.Detail, "/dev/null") || strings.Contains(d.Detail, "--mount") {
					t.Errorf("a trusted pin left a step nox could not see: %s", d.Detail)
				}
			}
		})
	}
}

// Pinned twice in one stage, a binary ends at its last pin (a downgrade too:
// apt refuses one without --allow-downgrades, and the build fails).
func TestTheLastPinWins(t *testing.T) {
	u5 := "apt-get install -y --allow-downgrades libexpat1=2.5.0-1+deb12u5"
	if r := scanPinned(t, []byte(golangFrom+"RUN "+u5+"\nRUN "+expatPin+"\n"), golangBookwormStatus); r.vulns["DEBIAN-CVE-2026-113351"].RuleID != "" {
		t.Error("deb12u6 is pinned last; the advisory it fixes must clear")
	}
	if r := scanPinned(t, []byte(golangFrom+"RUN "+expatPin+"\nRUN "+u5+"\n"), golangBookwormStatus); r.vulns["DEBIAN-CVE-2026-113351"].RuleID == "" {
		t.Error("deb12u5 is pinned last; the advisory must be reported")
	}
}

// apt-get options under which nothing is installed: a pin there is no install.
func TestAptThatInstallsNothingIsNotAPin(t *testing.T) {
	for _, opt := range []string{"-s", "--simulate", "--dry-run", "--just-print", "--no-act", "--recon",
		"-d", "--download-only", "--print-uris", "--assume-no", "-sy", "-yd", "-o APT::Get::Simulate=true", "-oAPT::Get::Download-Only=1"} {
		t.Run(opt, func(t *testing.T) {
			run := "RUN apt-get install -y " + opt + " libexpat1=2.5.0-1+deb12u6\n"
			r := scanPinned(t, []byte(golangFrom+run), golangBookwormStatus)
			if f, ok := r.vulns["DEBIAN-CVE-2026-113351"]; !ok || f.Metadata["version"] != "2.5.0-1+deb12u5" {
				t.Errorf("apt-get %s installs nothing; expat must stay at deb12u5 (reported=%v)", opt, ok)
			}
		})
	}
	// And -o with an explicit false still installs.
	r := scanPinned(t, []byte(golangFrom+"RUN apt-get install -y -o APT::Get::Simulate=false libexpat1=2.5.0-1+deb12u6\n"), golangBookwormStatus)
	if _, ok := r.vulns["DEBIAN-CVE-2026-113351"]; ok {
		t.Error("APT::Get::Simulate=false installs; the pin should hold")
	}
}

// Two images, only the second pinned: each image's steps are its own. Run
// against steps[0] for every image, or steps counted instead of matched by
// FROM line, and the pin lands on the wrong image (mutants M5 and M4).
func TestPinsStayWithTheirImage(t *testing.T) {
	cache := t.TempDir()
	d1 := seedImage(t, cache, map[string]string{"etc/os-release": bookwormRelease, "var/lib/dpkg/status": golangBookwormStatus, "etc/hostname": "one\n"})
	d2 := seedImage(t, cache, map[string]string{"etc/os-release": bookwormRelease, "var/lib/dpkg/status": golangBookwormStatus, "etc/hostname": "two\n"})
	scan := func(t *testing.T, df string) map[string]string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "Dockerfile")
		if err := os.WriteFile(p, []byte(df), 0o600); err != nil {
			t.Fatal(err)
		}
		a := NewAnalyzer(WithSource(expatSource()), WithDegradations(&degrade.Degradations{}),
			WithImages(&image.Client{CacheDir: cache, Offline: true}))
		_, fs, err := a.ScanArtifacts(context.Background(), []discovery.Artifact{{Path: "Dockerfile", AbsPath: p, Type: discovery.Container}})
		if err != nil {
			t.Fatal(err)
		}
		expatAt := map[string]string{} // digest -> expat version with DEBIAN-CVE-2026-113351, "" if none
		for _, f := range fs.Findings() {
			if f.Metadata["vuln_id"] == "DEBIAN-CVE-2026-113351" {
				_, dg, _ := strings.Cut(f.Metadata["image"], "@")
				expatAt[dg] = f.Metadata["version"]
			}
		}
		return expatAt
	}
	img := "docker.io/library/golang:1.26.12-bookworm@"
	t.Run("second image pinned", func(t *testing.T) {
		got := scan(t, "FROM "+img+d1+" AS one\nRUN echo one\nFROM "+img+d2+" AS two\nRUN "+expatPin+"\n")
		if got[d1] != "2.5.0-1+deb12u5" || got[d2] != "" {
			t.Errorf("unpinned image %s: %q (want deb12u5); pinned image %s: %q (want cleared)", d1[:15], got[d1], d2[:15], got[d2])
		}
	})
	t.Run("first image pinned", func(t *testing.T) {
		got := scan(t, "FROM "+img+d1+" AS one\nRUN "+expatPin+"\nFROM "+img+d2+" AS two\nRUN echo two\n")
		if got[d1] != "" || got[d2] != "2.5.0-1+deb12u5" {
			t.Errorf("pinned image: %q (want cleared); unpinned image: %q (want deb12u5)", got[d1], got[d2])
		}
	})
	t.Run("heredoc FROM between the stages", func(t *testing.T) {
		got := scan(t, "FROM "+img+d1+" AS one\nCOPY <<SQL /init.sql\nSELECT *\nFROM users\nSQL\nFROM "+img+d2+" AS two\nRUN "+expatPin+"\n")
		if got[d1] != "2.5.0-1+deb12u5" || got[d2] != "" {
			t.Errorf("unpinned image: %q (want deb12u5); pinned image: %q (want cleared)", got[d1], got[d2])
		}
	})
}

// A long list of steps is cut in what a person reads.
func TestBlindStepsAreCappedInMessages(t *testing.T) {
	var b strings.Builder
	b.WriteString(golangFrom)
	for i := 0; i < 12; i++ {
		b.WriteString("RUN apt-get upgrade -y\n")
	}
	r := scanPinned(t, []byte(b.String()), golangBookwormStatus)
	f := r.vulns["DEBIAN-CVE-2026-113351"]
	if !strings.Contains(f.Message, "and 7 more") || strings.Count(f.Message, "apt-get upgrade") != 5 {
		t.Errorf("message should list 5 steps and count the rest: %s", f.Message)
	}
	if !degradationMentions(r.deg, "and 7 more") {
		t.Errorf("degradation should list 5 steps and count the rest: %v", r.deg.Items())
	}
}
