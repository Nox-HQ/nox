package core

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"sync"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/srcfile"
)

// DegradeAnalyzerPanic marks a defect of nox: an analyzer panicked on a file,
// and what it would have found there is missing. Unlike other degradations it
// always makes `nox scan` exit 2, as nobody can choose to accept it beforehand.
const DegradeAnalyzerPanic = degrade.Kind("analyzer_panic")

// maxPanics is on how many files an analyzer may panic before it is given up.
const maxPanics = 10

// analyzerPanics collects the panics of a scan's analyzers.
type analyzerPanics struct {
	mu  sync.Mutex
	all []analyzerPanic
}

type analyzerPanic struct {
	analyzer, path, at, reason string
	gaveUp                     bool // the analyzer reports nothing at all
}

// analyzerRun runs an analyzer over the artifacts and hands over what it finds. It
// may run more than once; what the last run leaves behind counts.
type analyzerRun func(ctx context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error

// guard is the task that runs an analyzer, and again without the file it
// panicked on: one odd file costs what the analyzer would find in that file, not
// the report on everything else (#1435).
func (p *analyzerPanics) guard(name string, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet), run analyzerRun) analyzerTask {
	return func(ctx context.Context) error {
		left := artifacts
		for n := 1; ; n++ {
			var sets []*findings.FindingSet
			stop, err := recovered(func() error {
				return run(ctx, left, func(fs *findings.FindingSet) { sets = append(sets, fs) })
			})
			if stop == nil {
				for _, fs := range sets {
					addFindings(fs)
				}
				return err
			}
			found := analyzerPanic{analyzer: name, at: stop.At, reason: panicReason(stop.Value), gaveUp: n > maxPanics}
			i := panickedOn(ctx, left, stop.Path, run)
			if i >= 0 {
				found.path = left[i].Path
			} else {
				found.gaveUp = true
			}
			p.mu.Lock()
			p.all = append(p.all, found)
			p.mu.Unlock()
			if found.gaveUp {
				return nil
			}
			left = slices.Delete(slices.Clone(left), i, i+1)
		}
	}
}

// panickedOn is the index of the artifact without which run does not panic, or -1.
// The file read last is only a suspect: an analyzer may read them all before it
// looks at the first.
func panickedOn(ctx context.Context, artifacts []discovery.Artifact, suspect string, run analyzerRun) int {
	panics := func(some []discovery.Artifact) bool {
		stop, _ := recovered(func() error { return run(ctx, some, func(*findings.FindingSet) {}) })
		return stop != nil
	}
	if i := slices.IndexFunc(artifacts, func(a discovery.Artifact) bool { return a.AbsPath == suspect }); i >= 0 && panics(artifacts[i:i+1]) {
		return i
	}
	if panics(nil) {
		return -1 // it needs no file for it
	}
	// The shortest beginning that panics ends with the file.
	n := sort.Search(len(artifacts), func(n int) bool { return panics(artifacts[:n+1]) })
	if n == len(artifacts) {
		return -1 // it did not happen again
	}
	return n
}

func recovered(run func() error) (stop *srcfile.Panic, err error) {
	defer func() {
		if v := recover(); v != nil {
			var ok bool
			if stop, ok = v.(*srcfile.Panic); !ok {
				stop = &srcfile.Panic{Value: v}
			}
		}
	}()
	return nil, run()
}

// panicReason is what may be shown of a panic. Only the runtime's own errors say
// nothing of the file: a pattern built from its text quotes it, and the text may
// be a secret.
func panicReason(v any) string {
	if err, ok := v.(runtime.Error); ok {
		return err.Error()
	}
	return "panic"
}

// record adds the panics to the scan's degradations.
func (p *analyzerPanics) record(to *degrade.Degradations) {
	for _, f := range p.all {
		detail := "the " + f.analyzer + " analyzer stopped"
		if f.path != "" {
			detail += " on " + f.path
		}
		detail += ": " + f.reason
		if f.at != "" {
			detail += " in " + f.at
		}
		impact := fmt.Sprintf("its findings for this file are missing. This is a defect in nox (%s); please report it", f.analyzer)
		if f.gaveUp {
			impact = fmt.Sprintf("all its findings are missing. This is a defect in nox (%s); please report it", f.analyzer)
		}
		to.Add(DegradeAnalyzerPanic, detail, impact)
	}
}

// Stopped are the details of the analyzers that panicked. With any, the report is
// not a complete one.
func (r *ScanResult) Stopped() []string {
	var details []string
	for _, d := range r.Degradations {
		if d.Kind == DegradeAnalyzerPanic {
			details = append(details, d.Detail)
		}
	}
	return details
}
