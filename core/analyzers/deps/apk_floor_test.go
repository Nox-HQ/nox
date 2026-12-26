package deps

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/vulnsource"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/image"
)

// nox-hq/nox#1477: `RUN apk add 'busybox>=1.38.0-r13'` fails the build unless
// busybox r13 or newer is installed, so the built image cannot hold the
// busybox 1.38.0-r9 the base layer lists. nox reported the r9 advisories
// anyway. The floor is the lowest version the stage can hold: an advisory
// fixed at or below it is one the built image cannot have, and is not
// reported; one fixed above it is, and says what the floor is.

const apkImageDigest = "sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"

// alpineBusyboxContents is alpine:3.25's installed database, cut to the entry
// this issue is about.
func alpineBusyboxContents() image.Contents {
	return image.Contents{Distro: "alpine:v3.25", Packages: []image.Package{
		{Name: "busybox", Version: "1.38.0-r9", Ecosystem: "alpine:v3.25", Path: "lib/apk/db/installed"},
	}}
}

func alpineRecord(id, pkg, fixed string) vulnsource.Record {
	rec := vulnsource.Record{ID: id, Summary: id,
		Severity: []vulnsource.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []vulnsource.Affected{{
			Package: vulnsource.Package{Name: pkg, Ecosystem: "Alpine:v3.25"},
			Ranges:  []vulnsource.Range{{Type: "ECOSYSTEM", Events: []vulnsource.Event{{Introduced: "0"}}}},
		}},
	}
	if fixed != "" {
		rec.Affected[0].Ranges[0].Events = append(rec.Affected[0].Ranges[0].Events, vulnsource.Event{Fixed: fixed})
	}
	return rec
}

// busyboxSource: two advisories fixed at or below the issue's floor (r13), one
// fixed only above it, and one with no fix released.
func busyboxSource() *versionedSource {
	return &versionedSource{records: map[string][]vulnsource.Record{
		"busybox@1.38.0-r9": {
			alpineRecord("ALPINE-CVE-2026-124747", "busybox", "1.38.0-r13"), // at the floor
			alpineRecord("ALPINE-CVE-2025-60876", "busybox", "1.38.0-r11"),  // below the floor
			alpineRecord("ALPINE-CVE-2099-0001", "busybox", "1.38.0-r14"),   // above the floor
			alpineRecord("ALPINE-CVE-2099-0002", "busybox", ""),             // no fix
		},
	}}
}

// treeWithDockerfile writes exactly this Dockerfile as the container artifact.
func treeWithDockerfile(t testing.TB, dockerfile string) []discovery.Artifact {
	t.Helper()
	dir := t.TempDir()
	df := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(df, []byte(dockerfile), 0o644); err != nil {
		t.Fatal(err)
	}
	return []discovery.Artifact{{Path: "Dockerfile", AbsPath: df, Type: discovery.Container}}
}

// apkFloorDockerfile is the Dockerfile from the issue.
const apkFloorDockerfile = "FROM alpine:3.25@" + apkImageDigest + "\n" +
	"RUN apk upgrade --no-cache \\\n" +
	" && apk add --no-cache 'busybox>=1.38.0-r13'\n" +
	"USER 65532\n"

// scanApkDockerfile is scanApk with the Dockerfile written where it is read.
func scanApkDockerfile(t testing.TB, dockerfile string) scanResult {
	t.Helper()
	imgs := &fakeImages{contents: map[string]image.Contents{
		"alpine:3.25@" + apkImageDigest: alpineBusyboxContents(),
	}}
	deg := &degrade.Degradations{}
	a := NewAnalyzer(WithSource(busyboxSource()), WithDegradations(deg), WithImages(imgs))
	inv, fs, err := a.ScanArtifacts(context.Background(), treeWithDockerfile(t, dockerfile))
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

// The floor is enforced by the build: r13 or newer is installed, or the build
// fails. An advisory fixed at or below it cannot be in the built image, and is
// not reported; one fixed above it is, with the floor named.
func TestApkFloorSuppressesAdvisoriesItAlreadyFixes(t *testing.T) {
	r := scanApkDockerfile(t, apkFloorDockerfile)

	for _, id := range []string{"ALPINE-CVE-2026-124747", "ALPINE-CVE-2025-60876"} {
		if f, ok := r.vulns[id]; ok {
			t.Errorf("%s is fixed at or below the floor busybox is installed at (>=1.38.0-r13), yet reported: %s", id, f.Message)
		}
	}

	above, ok := r.vulns["ALPINE-CVE-2099-0001"]
	if !ok {
		t.Fatal("an advisory fixed only above the floor must still be reported")
	}
	if above.Metadata["apk_floor"] != "busybox>=1.38.0-r13" || above.Metadata["apk_floor_line"] != "3" {
		t.Errorf("the finding should name the floor and its line: %v", above.Metadata)
	}
	if !strings.Contains(above.Message, "floors busybox at busybox>=1.38.0-r13 (line 3)") {
		t.Errorf("the message should say what the floor is: %s", above.Message)
	}
	if above.Metadata["version"] != "1.38.0-r9" {
		t.Errorf("the floor does not change the version nox checked: %q", above.Metadata["version"])
	}

	if _, ok := r.vulns["ALPINE-CVE-2099-0002"]; !ok {
		t.Error("an advisory with no fix released must still be reported")
	}
}

// The floor moves the fingerprint of nothing: the note is for the reader.
func TestApkFloorDoesNotMoveTheFingerprint(t *testing.T) {
	with := scanApkDockerfile(t, apkFloorDockerfile)
	plain := scanApkDockerfile(t, "FROM alpine:3.25@"+apkImageDigest+"\n")

	f, ok := with.vulns["ALPINE-CVE-2099-0001"]
	g, ok2 := plain.vulns["ALPINE-CVE-2099-0001"]
	if !ok || !ok2 {
		t.Fatalf("ALPINE-CVE-2099-0001 must be reported with and without the floor: %v %v", ok, ok2)
	}
	if f.Fingerprint != g.Fingerprint {
		t.Errorf("the floor note moved the fingerprint: %s, without it %s", f.Fingerprint, g.Fingerprint)
	}
}

// `apk add 'busybox>=1.38.0-r13' || true` builds an image that may still hold
// the base image's busybox: the constraint is not trusted, so the advisories
// are still reported, and the scan says why.
func TestApkFloorUnderOrTrueIsNotTrusted(t *testing.T) {
	r := scanApkDockerfile(t, "FROM alpine:3.25@"+apkImageDigest+"\n"+
		"RUN apk add --no-cache 'busybox>=1.38.0-r13' || true\n")

	f, ok := r.vulns["ALPINE-CVE-2026-124747"]
	if !ok {
		t.Fatal("a floor whose failure the build swallows fixes nothing, yet its advisories were suppressed")
	}
	if f.Metadata["apk_floor"] != "" {
		t.Errorf("an untrusted floor must not be recorded as the version source: %v", f.Metadata)
	}
	if !degradationMentions(r.deg, "apk add busybox floored", "failure does not fail the build", "NOT checked") {
		t.Errorf("the scan should say the floor was not trusted; got %v", r.deg.Items())
	}
}

// A floor is the stage's: an apk add in one stage says nothing about the
// packages another stage's image holds.
func TestApkFloorIsTheStages(t *testing.T) {
	dockerfile := "FROM alpine:3.25@" + apkImageDigest + " AS build\n" +
		"RUN apk add --no-cache 'busybox>=1.38.0-r13'\n" +
		"FROM alpine:3.25@" + apkImageDigest + "\n" +
		"RUN echo hello\n"

	imgs := &fakeImages{contents: map[string]image.Contents{
		"alpine:3.25@" + apkImageDigest: alpineBusyboxContents(),
	}}
	deg := &degrade.Degradations{}
	a := NewAnalyzer(WithSource(busyboxSource()), WithDegradations(deg), WithImages(imgs))
	_, fs, err := a.ScanArtifacts(context.Background(), treeWithDockerfile(t, dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	// The second stage has no floor, so its busybox is reported at the base
	// image's version. (The first stage's is floored and does not ship.)
	reported := 0
	for _, f := range fs.Findings() {
		if f.RuleID != "VULN-001" || f.Metadata["vuln_id"] != "ALPINE-CVE-2026-124747" {
			continue
		}
		if f.Metadata["apk_floor"] != "" {
			t.Errorf("a floor from another stage was applied: %v", f.Metadata)
		}
		reported++
	}
	if reported != 1 {
		t.Errorf("the unfloored stage's advisory should be reported once, got %d", reported)
	}
}

// Alpine orders the -rN package revision as a number: r13 is newer than r9,
// which a lexical comparison gets backwards. Every ordering the floor relies
// on is checked here, and a version nox cannot read is refused rather than
// guessed.
func TestApkVersionCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.38.0-r13", "1.38.0-r9", 1, true},
		{"1.38.0-r9", "1.38.0-r13", -1, true},
		{"1.38.0-r13", "1.38.0-r13", 0, true},
		{"1.38.0", "1.38.0-r1", -1, true},
		{"1.38.1-r0", "1.38.0-r13", 1, true},
		{"1.38.0_rc1", "1.38.0", -1, true},
		{"1.38.0-r0", "1.38.0_p1-r0", -1, true},
		{"1.38", "1.38.0", 0, true},
		{"1.38.0-r13", "not a version", 0, false},
		{"1.38.0-r13", "", 0, false},
	} {
		got, ok := apkVersionCompare(c.a, c.b)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("apkVersionCompare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}
