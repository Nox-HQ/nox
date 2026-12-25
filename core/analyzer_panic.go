package core

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/report"
	"github.com/nox-hq/nox/core/srcfile"
)

// DegradeAnalyzerPanic marks a defect of nox: an analyzer panicked on a file,
// and what it would have found there is missing. Unlike other degradations it
// always makes `nox scan` exit 2, as nobody can choose to accept it beforehand.
const DegradeAnalyzerPanic = degrade.Kind(report.AnalyzerPanic)

// maxPanics is on how many files an analyzer may panic before it is given up.
const maxPanics = 10

// maxSearches is how often the file is searched for, if it is not the one read last.
const maxSearches = 3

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
	run = crashable(run, name)
	return func(ctx context.Context) error {
		left := artifacts
		searched := 0
		for n := 1; ; n++ {
			stop, err := attempt(ctx, left, addFindings, run)
			if stop == nil {
				return err
			}
			found := analyzerPanic{analyzer: name, at: stop.At, reason: panicReason(stop.Value), gaveUp: n > maxPanics}
			i := -1
			if !found.gaveUp {
				i = suspectOf(ctx, left, stop, run)
				if i < 0 && searched < maxSearches {
					searched++
					i = searchFor(ctx, left, stop, run)
				}
				found.gaveUp = i < 0
			}
			if i >= 0 {
				found.path = left[i].Path
			}
			p.mu.Lock()
			p.all = append(p.all, found)
			p.mu.Unlock()
			if found.gaveUp {
				// Whatever the attempts left behind in the scan is of some files only.
				_, _ = attempt(ctx, nil, func(*findings.FindingSet) {}, run)
				return nil
			}
			left = slices.Delete(slices.Clone(left), i, i+1)
		}
	}
}

// together is the task of two analyzers that share one run, both. If that panics,
// each runs on its own, so that neither pays for the other's defect and the one
// that has it is named.
func (p *analyzerPanics) together(artifacts []discovery.Artifact, addFindings func(*findings.FindingSet), both analyzerRun, apart ...analyzerTask) analyzerTask {
	both = crashable(both, "together")
	return func(ctx context.Context) error {
		stop, err := attempt(ctx, artifacts, addFindings, both)
		if stop == nil {
			return err
		}
		for _, one := range apart {
			if err := one(ctx); err != nil {
				return err
			}
		}
		return nil
	}
}

// crashAfter lets a test make an analyzer panic when it has read the files and noted
// all it will. Nil outside tests.
var crashAfter func(analyzer string, artifacts []discovery.Artifact)

func crashable(run analyzerRun, analyzer string) analyzerRun {
	crash := crashAfter
	if crash == nil {
		return run
	}
	return func(ctx context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
		err := run(ctx, artifacts, addFindings)
		crash(analyzer, artifacts)
		return err
	}
}

// attempt runs an analyzer once, and hands its findings over if it got through.
func attempt(ctx context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet), run analyzerRun) (*srcfile.Panic, error) {
	var sets []*findings.FindingSet
	stop, err := recovered(func() error {
		return run(ctx, artifacts, func(fs *findings.FindingSet) { sets = append(sets, fs) })
	})
	if stop == nil {
		for _, fs := range sets {
			addFindings(fs)
		}
	}
	return stop, err
}

// again reports whether run panics over the artifacts in the same place.
func again(ctx context.Context, artifacts []discovery.Artifact, stop *srcfile.Panic, run analyzerRun) bool {
	s, _ := attempt(ctx, artifacts, func(*findings.FindingSet) {}, run)
	return s != nil && s.At == stop.At
}

// suspectOf is the index of the file read last, if the panic comes from it, or -1. An
// analyzer may read them all before it looks at the first.
func suspectOf(ctx context.Context, artifacts []discovery.Artifact, stop *srcfile.Panic, run analyzerRun) int {
	i := slices.IndexFunc(artifacts, func(a discovery.Artifact) bool { return a.AbsPath == stop.Path })
	if i < 0 || !again(ctx, artifacts[i:i+1], stop, run) {
		return -1
	}
	return i
}

// searchFor is the index of the artifact without which run does not panic, or -1. It
// tries each half on its own, then the halves of the one that panics, which costs
// about two runs over everything.
func searchFor(ctx context.Context, artifacts []discovery.Artifact, stop *srcfile.Panic, run analyzerRun) int {
	if again(ctx, nil, stop, run) {
		return -1 // it needs no file for it
	}
	from, to := 0, len(artifacts)
	for to-from > 1 {
		mid := from + (to-from)/2
		switch {
		case again(ctx, artifacts[from:mid], stop, run):
			to = mid
		case again(ctx, artifacts[mid:to], stop, run):
			from = mid
		default:
			// It takes a file of each half, or did not happen again. The shortest
			// beginning that panics ends with the file.
			n := sort.Search(to-from, func(n int) bool { return again(ctx, artifacts[from:from+n+1], stop, run) })
			if n == to-from {
				return -1
			}
			return from + n
		}
	}
	if !again(ctx, artifacts[from:to], stop, run) {
		return -1
	}
	return from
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
			detail += " on " + visible(f.path)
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

// visible is a path that can be read in a message, whatever characters it has.
func visible(path string) string {
	if strings.ContainsFunc(path, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.Quote(path)
	}
	return path
}

// settle records the panics, or returns them as an error for a caller that did not
// ask for a partial result (see ScanOptions.Partial).
func (p *analyzerPanics) settle(partial bool, to *degrade.Degradations) error {
	if !partial && len(p.all) > 0 {
		var d degrade.Degradations
		p.record(&d)
		return report.Incomplete((&ScanResult{Degradations: d.Items()}).Stopped())
	}
	p.record(to)
	return nil
}

// of are the details of one analyzer's panics.
func (p *analyzerPanics) of(name string) []string {
	one := analyzerPanics{}
	for _, f := range p.all {
		if f.analyzer == name {
			one.all = append(one.all, f)
		}
	}
	var d degrade.Degradations
	one.record(&d)
	return (&ScanResult{Degradations: d.Items()}).Stopped()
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
