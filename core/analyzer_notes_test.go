package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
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

// A scan in which a file crashes an analyzer says the same of every other file as the
// scan without that file: the same findings, reasons, leads, routes and unfinished
// checks, each of them once.
//
// It is not parallel: crashAfter is one for the package.
func TestScanWithoutTheCrashingFile(t *testing.T) {
	const odd = "zz_odd.py"
	dir := t.TempDir()
	for suite, from := range map[string]string{
		"refutation-suite": filepath.Join("..", "testdata", "refutation-suite"),
		"precision-suite":  filepath.Join("..", "testdata", "precision-suite"),
		"authz":            filepath.Join("analyzers", "authz", "testdata", "safe"),
	} {
		if err := os.CopyFS(filepath.Join(dir, suite), os.DirFS(from)); err != nil {
			t.Fatal(err)
		}
	}
	for name, src := range map[string]string{"package-lock.json": "{", "mcp.json": "{", "app/imports.py": "import notapkg1\nimport os\n",
		"app/load.py": "import yaml\ngood = yaml.load(stream, Loader=yaml.SafeLoader)\n",
		"src/main/java/app/OrderController.java": "package app;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n@RequestMapping(\"/orders\")\npublic class OrderController {\n" +
			"  private final OrderRepository repo;\n  @GetMapping(\"/{id}\") public Order get(@PathVariable Long id) { return repo.findById(id).orElseThrow(); }\n" +
			"  @DeleteMapping(\"/{id}\") public void del(@PathVariable Long id) { repo.deleteById(id); }\n}\n",
		"web/app.js": "const app = require('express')();\napp.get('/users/:id', async (req, res) => { res.json(await User.findById(req.params.id)); });\napp.delete('/users/:id', async (req, res) => { await User.findByIdAndDelete(req.params.id); res.end(); });\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, "more", name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "more", name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scan := func() *ScanResult {
		res, err := RunScanWithOptions(dir, ScanOptions{Offline: true, RecordReasoning: true, Partial: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	want := scan()
	if err := os.WriteFile(filepath.Join(dir, odd), []byte("pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("scan.go")
	if err != nil {
		t.Fatal(err)
	}
	analyzers := []string{"deps", "agentflow"}
	for _, m := range regexp.MustCompile(`notes\.reasonsOf\("(\w+)"`).FindAllSubmatch(src, -1) {
		analyzers = append(analyzers, string(m[1]))
	}
	if len(analyzers) < 9 {
		t.Fatalf("only %v note anything", analyzers)
	}
	for _, name := range analyzers[2:] {
		family := strings.TrimSuffix(analyzerScope[name].rulePatterns[0], "*")
		if !slices.ContainsFunc(reasonLines(want), func(l string) bool { return strings.Contains(l, "candidate:"+family) }) {
			t.Errorf("the %s analyzer gives no reason for anything", name)
		}
	}
	t.Cleanup(func() { crashAfter = nil })
	for _, name := range analyzers {
		t.Run(name, func(t *testing.T) {
			var runs atomic.Int64
			crashAfter = func(analyzer string, artifacts []discovery.Artifact) {
				shared := analyzer == "together" && (name == "taintflow" || name == "agentflow")
				if analyzer != name && !shared {
					return
				}
				runs.Add(1)
				if slices.ContainsFunc(artifacts, func(a discovery.Artifact) bool { return a.Path == odd }) {
					panic("odd")
				}
			}
			got := scan()
			if stopped := got.Stopped(); len(stopped) != 1 || !strings.Contains(stopped[0], "the "+name+" analyzer stopped on "+odd) || runs.Load() < 3 {
				t.Fatalf("stopped: %v, after %d runs", stopped, runs.Load())
			}
			for part, pair := range map[string][2][]string{
				"findings":          {findingLines(got), findingLines(want)},
				"reasons":           {reasonLines(got), reasonLines(want)},
				"leads":             {jsonLines(t, got.ReportLeads()), jsonLines(t, want.ReportLeads())},
				"routes":            {jsonLines(t, got.ReportRoutes()), jsonLines(t, want.ReportRoutes())},
				"unfinished checks": {unfinishedLines(got), unfinishedLines(want)},
			} {
				if len(pair[1]) == 0 {
					t.Errorf("no %s to compare", part)
				}
				if !slices.Equal(pair[0], pair[1]) {
					t.Errorf("%s: %d, want %d; first difference %s", part, len(pair[0]), len(pair[1]), firstDifference(pair[0], pair[1]))
				}
			}
		})
	}
}

func findingLines(r *ScanResult) (lines []string) {
	for _, f := range r.Findings.Findings() {
		lines = append(lines, f.Fingerprint+" "+f.RuleID+" "+f.Location.FilePath+" "+string(f.Severity)+" "+string(f.Confidence))
	}
	slices.Sort(lines)
	return lines
}

func reasonLines(r *ScanResult) (lines []string) {
	for _, subject := range r.Reasoning.Subjects() {
		for _, c := range r.Reasoning.About(subject).Claims {
			lines = append(lines, fmt.Sprintf("%v %v %v %s %v %v", subject, c.Kind, c.Polarity, c.Statement, c.Provenance, c.Attributes))
		}
	}
	slices.Sort(lines)
	return lines
}

func unfinishedLines(r *ScanResult) (lines []string) {
	for _, d := range r.Degradations {
		if d.Kind != DegradeAnalyzerPanic {
			lines = append(lines, string(d.Kind)+" "+d.Detail)
		}
	}
	return lines
}

func jsonLines[T any](t *testing.T, items []T) (lines []string) {
	t.Helper()
	for _, it := range items {
		data, err := json.Marshal(it)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(data))
	}
	slices.Sort(lines)
	return lines
}

func firstDifference(a, b []string) string {
	for i := range max(len(a), len(b)) {
		if i >= len(a) || i >= len(b) || a[i] != b[i] {
			return fmt.Sprintf("%d: %.200q, want %.200q", i, append(a, "")[min(i, len(a))], append(b, "")[min(i, len(b))])
		}
	}
	return "none"
}
