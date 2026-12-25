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
		{"on every file", many, "", append(slices.Repeat([]string{"stopped on "}, maxPanics), "stopped: "), "all its findings"},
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
	if items := d.Items(); runs != 3 || len(items) != 1 || items[0].Detail != "the odd analyzer stopped: panic" || !strings.Contains(items[0].Impact, "all its findings") {
		t.Errorf("%d runs, %+v", runs, items)
	}
	broken := errors.New("broken")
	if err := panics.guard("odd", nil, nil, func(context.Context, []discovery.Artifact, func(*findings.FindingSet)) error { return broken })(context.Background()); !errors.Is(err, broken) {
		t.Errorf("error %v, want %v", err, broken)
	}
}

// The file read last may have a defect of its own. It is not the one that stopped the
// analyzer, which looks at the first file only after it has read them all.
func TestAnalyzerPanicOfAnotherPlace(t *testing.T) {
	run := func(_ context.Context, arts []discovery.Artifact, add func(*findings.FindingSet)) error {
		var files srcfile.Reader
		defer files.Close()
		var contents []string
		for _, a := range arts {
			content, err := files.Next(a.AbsPath)
			if err != nil {
				return err
			}
			contents = append(contents, string(content))
		}
		for _, c := range contents {
			odd(c)
			if c == "elsewhere" {
				panic(c)
			}
		}
		add(setOf(contents))
		return nil
	}
	var panics analyzerPanics
	var found []findings.Finding
	arts := filesOf(t, "one", "index", "two", "elsewhere")
	if err := panics.guard("odd", arts, func(fs *findings.FindingSet) { found = append(found, fs.Findings()...) }, run)(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(panics.all) != 2 || panics.all[0].path != "b.txt" || panics.all[1].path != "d.txt" || len(found) != 2 {
		t.Errorf("%+v, found %v", panics.all, found)
	}
}

// The search costs about two runs over everything, not one for each halving.
func TestAnalyzerPanicSearch(t *testing.T) {
	const files = 256
	arts := make([]discovery.Artifact, files)
	for i := range arts {
		arts[i].Path = strconv.Itoa(i)
	}
	stop := &srcfile.Panic{At: "here"}
	for _, c := range []struct {
		name string
		odd  []string // the files it takes, all of them
		want int
		most int // files read, at most
	}{
		{"first", []string{"0"}, 0, 2 * files},
		{"in the middle", []string{"100"}, 100, 2 * files},
		{"last", []string{"255"}, 255, 2 * files},
		{"two together", []string{"70", "200"}, 200, 9 * files},
		{"none", []string{"300"}, -1, 9 * files},
	} {
		read := 0
		got := searchFor(context.Background(), arts, stop, func(_ context.Context, some []discovery.Artifact, _ func(*findings.FindingSet)) error {
			read += len(some)
			found := 0
			for _, a := range some {
				if slices.Contains(c.odd, a.Path) {
					found++
				}
			}
			if found == len(c.odd) {
				panic(stop)
			}
			return nil
		})
		if got != c.want || read > c.most {
			t.Errorf("%s: %d, want %d, with %d files read, want at most %d", c.name, got, c.want, read, c.most)
		}
	}
	for n := range 2 {
		if got := searchFor(context.Background(), arts[:n], stop, func(context.Context, []discovery.Artifact, func(*findings.FindingSet)) error { return nil }); got != -1 {
			t.Errorf("it does not happen again, with %d files: %d", n, got)
		}
	}
}

// An analyzer for which the file has to be searched each time is given up sooner.
func TestAnalyzerPanicSearchesFew(t *testing.T) {
	var panics analyzerPanics
	arts := filesOf(t, append(slices.Repeat([]string{"index"}, maxSearches+2), "one")...)
	err := panics.guard("odd", arts, func(*findings.FindingSet) {}, func(_ context.Context, some []discovery.Artifact, _ func(*findings.FindingSet)) error {
		var files srcfile.Reader
		defer files.Close()
		var contents []string
		for _, a := range some {
			content, err := files.Next(a.AbsPath)
			if err != nil {
				return err
			}
			contents = append(contents, string(content))
		}
		for _, c := range contents {
			odd(c)
		}
		return nil
	})(context.Background())
	if err != nil || len(panics.all) != maxSearches+1 || !panics.all[maxSearches].gaveUp {
		t.Errorf("error %v, %+v", err, panics.all)
	}
}

// Given up, an analyzer leaves nothing in the scan: what an attempt collected is of
// some files only and would pass for all of them.
func TestAnalyzerPanicGivesUpClean(t *testing.T) {
	var panics analyzerPanics
	inventory := 0
	arts := filesOf(t, slices.Repeat([]string{"one", "index"}, maxPanics+1)...)
	err := panics.guard("odd", arts, func(*findings.FindingSet) { t.Error("findings") }, func(_ context.Context, some []discovery.Artifact, add func(*findings.FindingSet)) error {
		inventory = 0
		var files srcfile.Reader
		defer files.Close()
		for _, a := range some {
			content, err := files.Next(a.AbsPath)
			if err != nil {
				return err
			}
			inventory++
			odd(string(content))
		}
		add(setOf([]string{"x"}))
		return nil
	})(context.Background())
	if err != nil || inventory != 0 || !panics.all[len(panics.all)-1].gaveUp {
		t.Errorf("error %v, inventory of %d files, %+v", err, inventory, panics.all)
	}
}

// Two analyzers over one walk: a defect of the second costs nothing of the first.
func TestAnalyzerPanicTogether(t *testing.T) {
	for _, c := range []struct {
		name, contents string
		runs           string
		stopped        string
	}{
		{"none", "one two", "both", ""},
		{"second", "one index", "both first second second", "second b.txt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var runs, found []string
			reading := func(name string, defect bool) analyzerRun {
				return func(_ context.Context, arts []discovery.Artifact, add func(*findings.FindingSet)) error {
					if len(arts) != 1 {
						runs = append(runs, name)
					}
					var files srcfile.Reader
					defer files.Close()
					for _, a := range arts {
						content, err := files.Next(a.AbsPath)
						if err != nil {
							return err
						}
						if defect {
							odd(string(content))
						}
						add(setOf([]string{name + ":" + string(content)}))
					}
					return nil
				}
			}
			var panics analyzerPanics
			add := func(fs *findings.FindingSet) { found = append(found, fs.Findings()[0].Message) }
			arts := filesOf(t, append(strings.Fields(c.contents), "three")...)
			err := panics.together(arts, add, reading("both", true), panics.guard("first", arts, add, reading("first", false)), panics.guard("second", arts, add, reading("second", true)))(context.Background())
			if err != nil || strings.Join(runs, " ") != c.runs {
				t.Errorf("error %v, runs %v, want %s", err, runs, c.runs)
			}
			stopped := ""
			for _, p := range panics.all {
				stopped += p.analyzer + " " + p.path
			}
			if stopped != c.stopped {
				t.Errorf("stopped %q, want %q", stopped, c.stopped)
			}
			if c.stopped != "" && strings.Join(found, " ") != "first:one first:index first:three second:one second:three" {
				t.Errorf("found %v", found)
			}
		})
	}
}

func TestPanicNamesPathVisibly(t *testing.T) {
	p := analyzerPanics{all: []analyzerPanic{{analyzer: "odd", path: "a\tb.go", reason: "panic"}}}
	if got := p.of("odd"); len(got) != 1 || !strings.Contains(got[0], `a\tb.go`) {
		t.Errorf("%q", got)
	}
}

func TestVisible(t *testing.T) {
	for path, want := range map[string]string{"a b/é.go": "a b/é.go", "a\tb.go": `"a\tb.go"`} {
		if got := visible(path); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// Every report format says that something is missing.
func TestStoppedInReports(t *testing.T) {
	r := &ScanResult{Degradations: []Degradation{{Kind: degrade.OSV, Detail: "no OSV"}, {Kind: DegradeAnalyzerPanic, Detail: "the odd analyzer stopped on a.txt"}}}
	want := []string{"the odd analyzer stopped on a.txt"}
	if got := r.SARIFReporter("1").Stopped; !slices.Equal(got, want) {
		t.Errorf("SARIF: %v", got)
	}
	if got := r.HTMLReporter("1").Stopped; !slices.Equal(got, want) {
		t.Errorf("HTML: %v", got)
	}
}

// The analyzers stop in any order, and the report is the same each time.
func TestPanicsInOrder(t *testing.T) {
	all := []analyzerPanic{
		{analyzer: "ai", path: "b.go", reason: "panic"}, {analyzer: "ai", path: "a.go", reason: "panic"},
		{analyzer: "authz", reason: "panic", gaveUp: true}, {analyzer: "secrets", path: "a.go", reason: "panic"},
	}
	var first []Degradation
	for i := range all {
		p := analyzerPanics{all: append(slices.Clone(all[i:]), all[:i]...)}
		var d degrade.Degradations
		p.record(&d)
		if i == 0 {
			first = d.Items()
		}
		if !slices.Equal(d.Items(), first) {
			t.Errorf("%v, and before %v", d.Items(), first)
		}
		if got := p.of("ai"); len(got) != 2 || !strings.Contains(got[0], "a.go") || !strings.Contains(got[1], "b.go") {
			t.Errorf("of the ai analyzer: %v", got)
		}
	}
}

func TestPartialResult(t *testing.T) {
	var none, odd analyzerPanics
	odd.all = []analyzerPanic{{analyzer: "odd", path: "a.txt", reason: "panic"}}
	for _, c := range []struct {
		name    string
		panics  *analyzerPanics
		partial bool
		err     bool
		notes   int
	}{
		{"complete", &none, false, false, 0},
		{"complete, partial asked for", &none, true, false, 0},
		{"stopped", &odd, false, true, 0},
		{"stopped, partial asked for", &odd, true, false, 1},
	} {
		var d degrade.Degradations
		err := c.panics.settle(c.partial, &d)
		if (err != nil) != c.err || err != nil && !strings.Contains(err.Error(), "the odd analyzer stopped on a.txt") || len(d.Items()) != c.notes {
			t.Errorf("%s: error %v, %v", c.name, err, d.Items())
		}
	}
}
