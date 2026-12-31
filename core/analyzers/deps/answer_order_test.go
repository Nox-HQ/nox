package deps

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/nox-hq/nox-core/vulnsource"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/image"
)

// The same recorded answers, in whatever order they arrive, give the same
// reports: severity, fixed_in, aliases, EPSS and fingerprints
// (nox-hq/nox#1650). Several records here are one advisory under different
// names, rated and fixed differently.
func TestAnswerOrderDoesNotChangeReports(t *testing.T) {
	cvss := func(v string) []vulnsource.Severity {
		return []vulnsource.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/" + v}}
	}
	rec := func(id string, epss float64, sev []vulnsource.Severity, fixed string, aliases ...string) vulnsource.Record {
		return vulnsource.Record{
			ID: id, Summary: "summary of " + id, Aliases: aliases, Severity: sev,
			Priority: &vulnsource.Priority{Score: epss, EPSS: &epss},
			Affected: []vulnsource.Affected{{
				Package: vulnsource.Package{Name: "expat", Ecosystem: "Debian:12"},
				Ranges:  []vulnsource.Range{{Type: "ECOSYSTEM", Events: []vulnsource.Event{{Introduced: "0"}, {Fixed: fixed}}}},
			}},
		}
	}
	records := []vulnsource.Record{
		rec("DEBIAN-CVE-2099-1", 0.1, cvss("C:H/I:H/A:H"), "2.6-1", "CVE-2099-1"),
		rec("CVE-2099-1", 0.2, cvss("C:L/I:N/A:N"), "2.7-1", "GHSA-aaaa"),
		rec("GHSA-aaaa", 0.3, cvss("C:H/I:H/A:H"), "2.8-1", "CVE-2099-1"),
		rec("DEBIAN-CVE-2099-2", 0.4, nil, "2.6-2"),
		rec("DEBIAN-CVE-2099-3", 0.5, cvss("C:L/I:L/A:N"), "2.6-3", "CVE-2099-3"),
	}
	imgs := &fakeImages{contents: map[string]image.Contents{"base:1@" + goImageDigest: {
		Distro:   "debian:12",
		Packages: []image.Package{{Name: "expat", Version: "2.5.0-1", Ecosystem: "debian:12"}},
	}}}
	art := dockerfileTree(t, "base:1@"+goImageDigest)
	art = slices.DeleteFunc(art, func(a discovery.Artifact) bool { return a.Path == "go.mod" })

	rng := rand.New(rand.NewPCG(1650, 1))
	var first string
	for run := range 200 {
		shuffled := slices.Clone(records)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		for i := range shuffled {
			shuffled[i].Aliases = slices.Clone(shuffled[i].Aliases)
			rng.Shuffle(len(shuffled[i].Aliases), func(a, b int) {
				shuffled[i].Aliases[a], shuffled[i].Aliases[b] = shuffled[i].Aliases[b], shuffled[i].Aliases[a]
			})
		}
		src := &stubSource{name: "stub", records: map[string][]vulnsource.Record{"expat": shuffled}}
		_, fs, err := NewAnalyzer(WithSource(src), WithImages(imgs)).ScanArtifacts(context.Background(), art)
		if err != nil {
			t.Fatal(err)
		}
		fs.SortDeterministic()
		b, err := json.Marshal(fs.Findings())
		if err != nil {
			t.Fatal(err)
		}
		if first == "" {
			if len(fs.Findings()) < 3 {
				t.Fatalf("only %d findings", len(fs.Findings()))
			}
			first = string(b)
		} else if string(b) != first {
			t.Fatalf("run %d differs:\n%s\nfirst:\n%s", run, b, first)
		}
	}
}
