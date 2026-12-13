package threatmodel

import (
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/report"
)

// #1260: a waiver that matched no finding is recorded as a `suppression`
// degradation. It is a hygiene note: every check ran, and no evidence is
// missing. The model counted it as a check that did not complete. A failed
// lookup still does.
func TestOnlyIncompleteChecksAreCountedAsMissingEvidence(t *testing.T) {
	const incomplete = "did not complete"
	tests := []struct {
		name  string
		degs  []report.Degradation
		count int
	}{
		{"stale waivers only", []report.Degradation{
			{Kind: "suppression", Detail: "internal/domain/run/run_test.go:153 waives SEC-004 but matched no finding"},
			{Kind: "suppression", Detail: "internal/infrastructure/envconfig/cosignkey_test.go:45 waives SEC-163 but matched no finding"},
		}, 0},
		{"a failed lookup beside a stale waiver", []report.Degradation{
			{Kind: "osv_lookup", Detail: "lookup failed"},
			{Kind: "suppression", Detail: "x.go:1 waives SEC-004 but matched no finding"},
		}, 1},
		{"advisory degradations stay out", []report.Degradation{
			{Kind: "plugin", Detail: "optional plugin absent", Advisory: true},
		}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := fixture()
			in.Report.Meta.Degradations = tt.degs
			m := Build(in)
			if m.Provenance.Degradations != tt.count {
				t.Errorf("provenance.degradations = %d, want %d", m.Provenance.Degradations, tt.count)
			}
			var line string
			for _, l := range m.Limits {
				if strings.Contains(l, incomplete) {
					line = l
				}
			}
			switch {
			case tt.count == 0 && line != "":
				t.Errorf("limits say %q, but every check completed", line)
			case tt.count > 0 && !strings.HasPrefix(line, "1 check(s)"):
				t.Errorf("limits line %q, want one incomplete check", line)
			}
		})
	}
}
