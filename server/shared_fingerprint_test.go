package server

import (
	"context"
	"strings"
	"testing"

	nox "github.com/nox-hq/nox/core"
	"github.com/nox-hq/nox/core/baseline"
	"github.com/nox-hq/nox/core/findings"
)

// sharedFingerprint is a server whose last scan found three findings with one
// fingerprint, the first of them accepted.
func sharedFingerprint(t *testing.T) (s *Server, dir, fp string) {
	t.Helper()
	dir, fp = t.TempDir(), strings.Repeat("ab", 32)
	fs := findings.NewFindingSet()
	for _, line := range []int{10, 14, 18} {
		fs.Add(findings.Finding{RuleID: "IAC-1", Fingerprint: fp, Severity: findings.SeverityCritical, Location: findings.Location{FilePath: "d.yaml", StartLine: line}})
	}
	fs.SetStatus(0, findings.StatusVEXNotAffected)
	s = New("0.1.0", nil)
	s.setCache("", &nox.ScanResult{Findings: fs})
	return s, dir, fp
}

func TestALookupShowsTheOpenFinding(t *testing.T) {
	s, _, fp := sharedFingerprint(t)
	for _, tc := range []struct {
		status        findings.Status
		line, matches int
		open          int
	}{{findings.StatusNew, 14, 3, 2}, {findings.StatusVEXNotAffected, 10, 3, 0}} {
		var got fingerprintLookupOutput
		res, err := s.handleFindingByFingerprint(context.Background(), findingByFingerprintInput{Fingerprint: fp[:12]})
		if err != nil {
			t.Fatal(err)
		}
		decode(t, res, &got)
		if !got.Found || got.Location == nil || got.Status != tc.status || got.Location.StartLine != tc.line || got.Matches != tc.matches || got.Open != tc.open {
			t.Errorf("got %+v at %+v, want %+v", got, got.Location, tc)
		}
		all := s.getCache("").result.Findings
		all.SetStatus(1, findings.StatusVEXNotAffected)
		all.SetStatus(2, findings.StatusVEXNotAffected)
	}
}

// Each call accepts one open finding. Once none is open, nothing is added.
func TestAddingToTheBaselineTakesOneOpenFinding(t *testing.T) {
	ctx := context.Background()
	for name, add := range map[string]func(*Server, string, string) (string, error){
		"baseline_add": func(s *Server, dir, fp string) (string, error) {
			return s.handleBaselineAdd(ctx, baselineAddInput{Path: dir, Fingerprint: fp, Reason: "reviewed", Confirmed: true})
		},
		"baseline_add_many": func(s *Server, dir, fp string) (string, error) {
			return s.handleBaselineAddMany(ctx, baselineAddManyInput{Path: dir, Fingerprints: []string{fp}, Reason: "reviewed", Confirmed: true})
		},
	} {
		s, dir, fp := sharedFingerprint(t)
		for i, want := range []string{"vex_not_affected baselined ", "vex_not_affected baselined baselined", "vex_not_affected baselined baselined"} {
			said, err := add(s, dir, fp)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range s.getCache("").result.Findings.Findings() {
				got = append(got, string(f.Status))
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s, call %d: %q, want %q", name, i+1, got, want)
			}
			bl, err := baseline.Load(baseline.DefaultPath(dir))
			if err != nil {
				t.Fatal(err)
			}
			if n := min(i+1, 2); bl.Len() != n {
				t.Errorf("%s, call %d: %d entries, want %d", name, i+1, bl.Len(), n)
			}
			if i == 2 && !strings.Contains(said, "already") {
				t.Errorf("%s does not say that nothing is left to accept: %s", name, said)
			}
		}
	}
}

// A fingerprint repeated in one call takes one open finding each time.
func TestAddingAFingerprintSeveralTimesInOneCall(t *testing.T) {
	s, dir, fp := sharedFingerprint(t)
	said, err := s.handleBaselineAddMany(context.Background(), baselineAddManyInput{Path: dir, Fingerprints: []string{fp, fp, fp}, Reason: "reviewed", Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range s.getCache("").result.Findings.Findings() {
		if f.Status.IsActive() {
			t.Errorf("line %d is still open", f.Location.StartLine)
		}
	}
	bl, err := baseline.Load(baseline.DefaultPath(dir))
	if err != nil || bl.Len() != 2 || !strings.Contains(said, `"already_accepted"`) {
		t.Errorf("%d entries, want 2 and one already accepted: %v\n%s", bl.Len(), err, said)
	}
}
