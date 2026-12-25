package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/parallel"
	"github.com/nox-hq/nox/core/srcfile"
)

func filesOf(t *testing.T, contents ...string) []discovery.Artifact {
	t.Helper()
	dir := t.TempDir()
	var arts []discovery.Artifact
	for i, c := range contents {
		name := string(rune('a'+i)) + ".txt"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		arts = append(arts, discovery.Artifact{Path: name, AbsPath: filepath.Join(dir, name)})
	}
	return arts
}

// odd stands for an analyzer with a defect: it panics on a file by its content,
// and otherwise reports the content.
func odd(content string) string {
	switch {
	case content == "index":
		return content[len(content)+len(os.Args)*0:][:1]
	case strings.HasPrefix(content, "("):
		regexp.MustCompile(content)
	}
	return content
}

func setOf(messages []string) *findings.FindingSet {
	fs := findings.NewFindingSet()
	for i, m := range messages {
		fs.Add(findings.Finding{RuleID: "ODD-001", Message: m, Fingerprint: strconv.Itoa(i)})
	}
	return fs
}

func TestAnalyzerPanic(t *testing.T) {
	inOrder := func() analyzerRun {
		return func(_ context.Context, arts []discovery.Artifact, add func(*findings.FindingSet)) error {
			var files srcfile.Reader
			defer files.Close()
			var got []string
			for _, a := range arts {
				content, err := files.Next(a.AbsPath)
				if err != nil {
					return err
				}
				got = append(got, odd(string(content)))
			}
			add(setOf(got))
			return nil
		}
	}
	// It reads all the files before it looks at the first.
	afterwards := func() analyzerRun {
		return func(_ context.Context, arts []discovery.Artifact, add func(*findings.FindingSet)) error {
			var files srcfile.Reader
			defer files.Close()
			var contents, got []string
			for _, a := range arts {
				content, err := files.Next(a.AbsPath)
				if err != nil {
					return err
				}
				contents = append(contents, string(content))
			}
			for _, c := range contents {
				got = append(got, odd(c))
			}
			add(setOf(got))
			return nil
		}
	}
	atOnce := func() analyzerRun {
		return func(ctx context.Context, arts []discovery.Artifact, add func(*findings.FindingSet)) error {
			got, err := parallel.Map(ctx, len(arts), func(i int) (string, error) {
				var files srcfile.Reader
				defer files.Close()
				content, err := files.Next(arts[i].AbsPath)
				return odd(string(content)), err
			})
			add(setOf(got))
			return err
		}
	}
	many := slices.Repeat([]string{"index"}, maxPanics+2)
	for _, tc := range []struct {
		name     string
		contents []string
		found    string
		details  []string
		impact   string
	}{
		{"none", []string{"one", "two"}, "one two", nil, ""},
		{"one file", []string{"one", "index", "two"}, "one two",
			[]string{"the odd analyzer stopped on b.txt: runtime error: slice bounds out of range [:1] with length 0 in core.odd:"}, "for this file"},
		{"two files", []string{"index", "one", "index"}, "one",
			[]string{"stopped on a.txt: runtime error", "stopped on c.txt: runtime error"}, "for this file"},
		{"a pattern that quotes the file", []string{"(hunter2", "one"}, "one", []string{"stopped on a.txt: panic in core.odd:"}, "for this file"},
		{"on every file", many, "", slices.Repeat([]string{"stopped on "}, maxPanics+1), "all its findings"},
	} {
		for way, analyzer := range map[string]func() analyzerRun{"in order": inOrder, "afterwards": afterwards, "at once": atOnce} {
			t.Run(tc.name+" "+way, func(t *testing.T) {
				var found []string
				var panics analyzerPanics
				arts := filesOf(t, tc.contents...)
				before := slices.Clone(arts)
				run := panics.guard("odd", arts, func(fs *findings.FindingSet) {
					for _, f := range fs.Findings() {
						found = append(found, f.Message)
					}
				}, analyzer())
				if err := run(context.Background()); err != nil {
					t.Fatal(err)
				}
				if got := strings.Join(found, " "); got != tc.found {
					t.Errorf("found %q, want %q", got, tc.found)
				}
				if !slices.Equal(arts, before) {
					t.Error("the artifacts, which every analyzer reads, were changed")
				}
				var d degrade.Degradations
				panics.record(&d)
				items := d.Items()
				if len(items) != len(tc.details) {
					t.Fatalf("%d degradations, want %d: %v", len(items), len(tc.details), items)
				}
				for i, it := range items {
					if it.Kind != DegradeAnalyzerPanic || !it.Blocks() || !strings.Contains(it.Detail, tc.details[i]) || strings.Contains(it.Detail+it.Impact, "hunter2") {
						t.Errorf("%+v, want the detail %q", it, tc.details[i])
					}
				}
				if n := len(items); n > 0 && !slices.ContainsFunc(items, func(it degrade.Degradation) bool { return strings.Contains(it.Impact, tc.impact) }) {
					t.Errorf("impact %q, want %q", items[n-1].Impact, tc.impact)
				}
			})
		}
	}
}

// What an analyzer leaves in the scan besides findings is that of its last run, over
// all files but the odd one.
func TestAnalyzerPanicLastRun(t *testing.T) {
	var last []string
	var panics analyzerPanics
	added := 0
	arts := filesOf(t, "one", "two", "index", "three")
	err := panics.guard("odd", arts, func(*findings.FindingSet) { added++ }, func(_ context.Context, some []discovery.Artifact, add func(*findings.FindingSet)) error {
		last = nil
		for _, a := range some {
			content, err := os.ReadFile(a.AbsPath)
			if err != nil {
				return err
			}
			last = append(last, odd(string(content)))
		}
		add(setOf(last))
		return nil
	})(context.Background())
	if err != nil || added != 1 || strings.Join(last, " ") != "one two three" {
		t.Errorf("error %v, findings handed over %d times, last run %v", err, added, last)
	}
	if len(panics.all) != 1 || panics.all[0].path != "c.txt" {
		t.Errorf("%+v", panics.all)
	}
}

// Outside a file there is nothing to leave out, and an error is no panic.
func TestAnalyzerPanicWithoutFile(t *testing.T) {
	var panics analyzerPanics
	runs := 0
	if err := panics.guard("odd", filesOf(t, "one"), nil, func(context.Context, []discovery.Artifact, func(*findings.FindingSet)) error {
		runs++
		panic("no file")
	})(context.Background()); err != nil {
		t.Fatal(err)
	}
	var d degrade.Degradations
	panics.record(&d)
	if items := d.Items(); runs != 2 || len(items) != 1 || items[0].Detail != "the odd analyzer stopped: panic" || !strings.Contains(items[0].Impact, "all its findings") {
		t.Errorf("%d runs, %+v", runs, items)
	}
	broken := errors.New("broken")
	if err := panics.guard("odd", nil, nil, func(context.Context, []discovery.Artifact, func(*findings.FindingSet)) error { return broken })(context.Background()); !errors.Is(err, broken) {
		t.Errorf("error %v, want %v", err, broken)
	}
}

// A baseline or a badge is made from what a scan did not find, so RunScan gives
// no result when an analyzer stopped.
func TestOnlyComplete(t *testing.T) {
	stopped := &ScanResult{Degradations: []Degradation{{Kind: degrade.OSV, Detail: "no OSV"}, {Kind: DegradeAnalyzerPanic, Detail: "the odd analyzer stopped on a.txt"}}}
	if r, err := onlyComplete(stopped, nil); r != nil || err == nil || !strings.Contains(err.Error(), "the odd analyzer stopped on a.txt") {
		t.Errorf("%v, %v", r, err)
	}
	ok := &ScanResult{Degradations: stopped.Degradations[:1]}
	if r, err := onlyComplete(ok, nil); r != ok || err != nil {
		t.Errorf("%v, %v", r, err)
	}
	if notes := stopped.SARIFReporter("1").Stopped; !slices.Equal(notes, []string{"the odd analyzer stopped on a.txt"}) {
		t.Errorf("SARIF: %v", notes)
	}
	if notes := stopped.HTMLReporter("1").Stopped; len(notes) != 1 {
		t.Errorf("HTML: %v", notes)
	}
}
