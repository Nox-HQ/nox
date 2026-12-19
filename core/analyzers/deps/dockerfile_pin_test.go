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
func seedImage(t *testing.T, cache string, files map[string]string) string {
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

// pinTree writes a fixture Dockerfile with its FROM digest replaced by
// digest, the seeded image's.
func pinTree(t *testing.T, dockerfile []byte, digest string) []discovery.Artifact {
	t.Helper()
	dir := t.TempDir()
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
}

func scanPinned(t *testing.T, dockerfile []byte, status string) scanResult {
	t.Helper()
	cache := t.TempDir()
	digest := seedImage(t, cache, map[string]string{"etc/os-release": bookwormRelease, "var/lib/dpkg/status": status})
	deg := &degrade.Degradations{}
	a := NewAnalyzer(WithSource(expatSource()), WithDegradations(deg),
		WithImages(&image.Client{CacheDir: cache, Offline: true}))
	inv, fs, err := a.ScanArtifacts(context.Background(), pinTree(t, dockerfile, digest))
	if err != nil {
		t.Fatal(err)
	}
	r := scanResult{inv: inv, vulns: map[string]findings.Finding{}, deg: deg}
	for _, f := range fs.Findings() {
		if f.RuleID == "VULN-001" {
			r.vulns[f.Metadata["vuln_id"]] = f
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
	if !degradationMentions(r.deg, "Dockerfile:3: installs curl=7.88.1-10+deb12u14", "NOT checked") {
		t.Errorf("a pinned package the base lacks is not checked, and must say so: %v", r.deg.Items())
	}
	if !degradationMentions(r.deg, "Dockerfile:4: pins cpp=4:12.2.0-4", "gcc-defaults") {
		t.Errorf("a pin whose source version cannot be derived must say so: %v", r.deg.Items())
	}
	// bsdutils carries an epoch its source does not: util-linux moves to
	// 2.38.1-5+deb12u4.
	if !hasPackage(r.inv, "util-linux", "2.38.1-5+deb12u4") || hasPackage(r.inv, "util-linux", "2.38.1-5+deb12u3") {
		t.Errorf("util-linux should follow the bsdutils pin: %v", r.inv.Packages())
	}
}
