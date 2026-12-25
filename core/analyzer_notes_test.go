package core

import (
	"context"
	"os"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/evidence"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/reasoning"
)

// An analyzer that panicked runs several times over some of the files. What it noted
// then is not in the scan, or a reason would stand there once for each run.
func TestAnalyzerNotesOfLastRun(t *testing.T) {
	for _, asked := range []bool{true, false} {
		var reasons *reasoning.Store
		if asked {
			reasons = reasoning.New()
		}
		scan := &degrade.Degradations{}
		scan.Add(degrade.Config, "of the scan", "")
		notes := newAnalyzerNotes(reasons, scan)
		var store *reasoning.Store
		notes.reasonsOf("odd", func(s *reasoning.Store) { store = s })
		deg := notes.degradationsOf("odd")
		var panics analyzerPanics
		runs := 0
		arts := filesOf(t, "one", "index", "two", "index")
		err := panics.guard("odd", arts, func(*findings.FindingSet) {}, notes.afresh(func(_ context.Context, some []discovery.Artifact, _ func(*findings.FindingSet)) error {
			runs++
			for _, a := range some {
				store.Refute(reasoning.Candidate("ODD-001", a.Path, 1, 1), evidence.KindStatic, "nox", "odd", "read")
				deg.Add(degrade.Lockfile, "not parsed: "+a.Path, "")
				deg.AddAdvisory(degrade.Plugin, "hint: "+a.Path, "")
				content, err := os.ReadFile(a.AbsPath)
				if err != nil {
					return err
				}
				odd(string(content))
			}
			return nil
		}, "odd"))(context.Background())
		notes.settle()
		if err != nil || runs < 4 {
			t.Fatalf("error %v, %d runs", err, runs)
		}
		want := 0
		if asked {
			want = 1
		}
		for path, n := range map[string]int{"a.txt": want, "b.txt": 0, "c.txt": want, "d.txt": 0} {
			if got := reasons.About(reasoning.Candidate("ODD-001", path, 1, 1)); len(got.Claims) != n {
				t.Errorf("%s: %d reasons, want %d", path, len(got.Claims), n)
			}
		}
		items := scan.Items()
		blocking := 0
		for _, d := range items {
			if d.Blocks() {
				blocking++
			}
		}
		if len(items) != 5 || blocking != 3 {
			t.Errorf("%d degradations, %d blocking: %v", len(items), blocking, items)
		}
		// Afterwards the analyzer notes in the scan directly.
		if store != reasons {
			t.Error("a reason given after the run would be lost")
		}
	}
}
