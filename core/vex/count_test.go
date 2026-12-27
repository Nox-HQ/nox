package vex

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/findings"
)

// openLines applies the statements to findings that share one fingerprint and returns
// the lines of those no statement is applied to.
func openLines(t *testing.T, statements string, lines []int, prepare func(*findings.FindingSet)) (open []int, said []Note) {
	t.Helper()
	var doc Document
	if err := json.Unmarshal([]byte(`{"timestamp": "2026-06-01T00:00:00Z", "statements": [`+statements+`]}`), &doc); err != nil {
		t.Fatal(err)
	}
	fs := findings.NewFindingSet()
	for _, l := range lines {
		fs.Add(findings.Finding{RuleID: "IAC-1", Fingerprint: "same", Location: findings.Location{FilePath: "d.yaml", StartLine: l, StartColumn: 1}})
	}
	if prepare != nil {
		prepare(fs)
	}
	_, said = ApplyVEX(fs, &doc, project(1))
	for _, f := range fs.Findings() {
		if f.Status == "" {
			open = append(open, f.Location.StartLine)
		}
	}
	slices.Sort(open)
	return open, said
}

func pinnedAt(status, at string, places ...string) string {
	b, _ := json.Marshal(places)
	return fmt.Sprintf(`{"vulnerability": "IAC-1", "status": %q, "timestamp": %q, "_nox_fingerprint": "same", "_nox_locations": %s}`, status, at, b)
}

func TestAStatementAcceptsAsManyFindingsAsItNames(t *testing.T) {
	const day = "2026-06-01T00:00:00Z"
	one := func(places ...string) string { return pinnedAt("not_affected", day, places...) }
	for _, tc := range []struct {
		name, statements string
		lines, open      []int
	}{
		{"its own finding", one("d.yaml:10"), []int{10}, nil},
		{"a second one below", one("d.yaml:10"), []int{10, 14}, []int{14}},
		{"a second one above", one("d.yaml:10"), []int{4, 10}, []int{4}},
		{"two places, three findings", one("d.yaml:10", "d.yaml:14"), []int{4, 10, 14}, []int{4}},
		{"it moved", one("d.yaml:10"), []int{12}, nil},
		{"both moved", one("d.yaml:10", "d.yaml:14"), []int{12, 16}, nil},
		{"one of two moved", one("d.yaml:10", "d.yaml:14"), []int{10, 16}, nil},
		{"moved, and a new one below", one("d.yaml:10"), []int{12, 20}, []int{20}},
		{"no place named", one(), []int{10, 14}, []int{14}},
		{"two statements without a place", one() + "," + one(), []int{10, 14}, []int{14}},
		{"with and without a place", one() + "," + one("d.yaml:14"), []int{10, 14}, []int{10}},
		{"two statements, two places", one("d.yaml:14") + "," + one("d.yaml:10"), []int{4, 10, 14}, []int{4}},
		{"two statements, the same place", one("d.yaml:10") + "," + pinnedAt("fixed", "2026-07-01T00:00:00Z", "d.yaml:10"), []int{10, 14}, []int{14}},
		{"the same place twice", one("d.yaml:10", "d.yaml:10"), []int{10, 14}, []int{14}},
		{"a place in another file", one("d.yaml:10", "e.yaml:14"), []int{10, 14}, []int{14}},
		{"only places in another file", one("e.yaml:10", "e.yaml:14"), []int{10, 14}, []int{14}},
		{"a place without a line", one("d.yaml"), []int{10, 14}, []int{14}},
		{"a file and a line of it", one("d.yaml", "d.yaml:10"), []int{10, 14}, []int{14}},
		{"a line and its file", one("d.yaml:10", "d.yaml"), []int{10, 14}, []int{14}},
		{"a file and a line in another statement", one("d.yaml") + "," + one("d.yaml:14"), []int{10, 14}, []int{10}},
		{"a line and a file in another statement", one("d.yaml:14") + "," + one("./d.yaml"), []int{10, 14}, []int{10}},
		{"a file and two lines of it", one("d.yaml", "d.yaml:10", "d.yaml:14"), []int{10, 14, 18}, []int{18}},
		{"a file and a line of another", one("d.yaml", "e.yaml:3"), []int{10, 14}, []int{14}},
		{"what is no place", one("", ":", "d.yaml:x", "d.yaml:-1"), []int{10, 14}, []int{14}},
		{"two findings on the named line", one("d.yaml:10"), []int{10, 10}, []int{10}},
		{"a newer affected", one("d.yaml:10") + "," + pinnedAt("affected", "2026-07-01T00:00:00Z"), []int{10, 14}, []int{10, 14}},
		{"under investigation", pinnedAt("under_investigation", day, "d.yaml:10"), []int{10, 14}, []int{14}},
		{"under investigation, two places", pinnedAt("under_investigation", day, "d.yaml:10", "d.yaml:14"), []int{10, 14}, nil},
		{"and one for the whole rule", one("d.yaml:10") + `,{"vulnerability": "IAC-1", "status": "not_affected"}`, []int{10, 14}, nil},
		{"and one for the project", one("d.yaml:10") + `,{"vulnerability": "IAC-1", "status": "not_affected", "products": ["@acme/shop"]}`, []int{10, 14}, nil},
		{"and one for another product", one("d.yaml:10") + `,{"vulnerability": "IAC-1", "status": "not_affected", "products": ["pkg:npm/other@1.0.0"]}`, []int{10, 14}, []int{14}},
	} {
		// Whatever order the findings come in.
		for _, lines := range [][]int{tc.lines, reversed(tc.lines)} {
			if open, _ := openLines(t, tc.statements, lines, nil); !slices.Equal(open, tc.open) {
				t.Errorf("%s: findings at %v, open %v, want %v", tc.name, lines, open, tc.open)
			}
		}
	}
}

func reversed(in []int) []int {
	out := slices.Clone(in)
	slices.Reverse(out)
	return out
}

// A finding hidden another way keeps its place.
func TestAHiddenFindingKeepsItsPlace(t *testing.T) {
	for _, status := range []findings.Status{findings.StatusBaselined, findings.StatusSuppressed} {
		open, _ := openLines(t, pinnedAt("not_affected", "2026-06-01T00:00:00Z", "d.yaml:10"), []int{10, 14}, func(fs *findings.FindingSet) {
			for i, f := range fs.Findings() {
				if f.Location.StartLine == 10 {
					fs.SetStatus(i, status)
				}
			}
		})
		if !slices.Equal(open, []int{14}) {
			t.Errorf("%s: open %v, want the second one", status, open)
		}
	}
}

// A rule taken out of service leaves its fingerprint with the finding, and it is counted too.
func TestAnOlderFingerprintIsCountedToo(t *testing.T) {
	fs := findings.NewFindingSet()
	for _, l := range []int{10, 14} {
		fs.Add(findings.Finding{RuleID: "IAC-2", Fingerprint: "new", AliasFingerprints: []string{"same"}, Location: findings.Location{FilePath: "d.yaml", StartLine: l}})
	}
	doc := &Document{Statements: []Statement{{VulnerabilityID: "IAC-1", Status: StatusNotAffected, NoxFingerprint: "same", NoxLocations: []string{"d.yaml:14"}}}}
	if n, _ := ApplyVEX(fs, doc, nil); n != 1 {
		t.Errorf("%d findings accepted, want 1", n)
	}
	if got := fs.Findings()[1].Status; got != findings.StatusVEXNotAffected {
		t.Errorf("the named finding is %q", got)
	}
}

func TestFindingsOverTheCountAreNamed(t *testing.T) {
	_, said := openLines(t, pinnedAt("not_affected", "2026-06-01T00:00:00Z", "d.yaml:10"), []int{4, 10, 14}, nil)
	if len(said) != 1 {
		t.Fatalf("said %v, want one note", said)
	}
	for _, want := range []string{"IAC-1", "d.yaml:4", "d.yaml:14", "1 finding"} {
		if !strings.Contains(said[0].Detail, want) {
			t.Errorf("%q does not say %q", said[0].Detail, want)
		}
	}
	if strings.Contains(said[0].Detail, "d.yaml:10") {
		t.Errorf("%q names the accepted finding", said[0].Detail)
	}
	for _, want := range []string{"Review", "`_nox_locations`"} {
		if !strings.Contains(said[0].Impact, want) {
			t.Errorf("%q does not say %q", said[0].Impact, want)
		}
	}
	if _, said := openLines(t, pinnedAt("not_affected", "2026-06-01T00:00:00Z", "d.yaml:10"), []int{10}, nil); len(said) != 0 {
		t.Errorf("nothing is over the count, but it said %v", said)
	}
	// What another statement accepts is not over the count.
	_, said = openLines(t, pinnedAt("not_affected", "2026-06-01T00:00:00Z", "d.yaml:10")+`,{"vulnerability": "IAC-1", "status": "not_affected", "products": ["@acme/shop"]}`, []int{10, 14}, nil)
	for _, n := range said {
		if strings.Contains(n.Detail, "d.yaml:14") {
			t.Errorf("a finding another statement accepts is named: %q", n.Detail)
		}
	}
}
