package core

import (
	"context"
	"slices"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/reasoning"
)

// analyzerNotes is what the analyzers leave in a scan besides their findings: why
// they reported something or not, and what they could not check. An analyzer that
// panicked runs again (see analyzerPanics.guard), so each keeps its notes apart, and
// starts them afresh with every run. Those of the last run count.
type analyzerNotes struct {
	reasons      *reasoning.Store // nil when nobody asked for them
	degradations *degrade.Degradations
	order        []string
	by           map[string]*notesOfOne
}

type notesOfOne struct {
	reasons      *reasoning.Store
	record       func(*reasoning.Store)
	degradations *degrade.Degradations
}

func newAnalyzerNotes(reasons *reasoning.Store, degradations *degrade.Degradations) *analyzerNotes {
	return &analyzerNotes{reasons: reasons, degradations: degradations, by: map[string]*notesOfOne{}}
}

func (n *analyzerNotes) of(name string) *notesOfOne {
	one := n.by[name]
	if one == nil {
		one = &notesOfOne{degradations: &degrade.Degradations{}}
		n.by[name] = one
		n.order = append(n.order, name)
	}
	return one
}

// reasonsOf has an analyzer record its reasons apart; record tells it where to.
func (n *analyzerNotes) reasonsOf(name string, record func(*reasoning.Store)) {
	n.of(name).record = record
}

// degradationsOf is where an analyzer adds the checks it could not complete.
func (n *analyzerNotes) degradationsOf(name string) *degrade.Degradations {
	return n.of(name).degradations
}

// afresh is run, forgetting first what an earlier run of the analyzers noted.
func (n *analyzerNotes) afresh(run analyzerRun, names ...string) analyzerRun {
	var all []*notesOfOne
	for _, name := range names {
		all = append(all, n.of(name))
	}
	return func(ctx context.Context, artifacts []discovery.Artifact, addFindings func(*findings.FindingSet)) error {
		for _, one := range all {
			*one.degradations = degrade.Degradations{}
			if n.reasons != nil && one.record != nil {
				one.reasons = reasoning.New()
				one.record(one.reasons)
			}
		}
		return run(ctx, artifacts, addFindings)
	}
}

// settle adds the notes to the scan's. What an analyzer is asked afterwards, such as
// the flows across files, it notes there directly.
func (n *analyzerNotes) settle() {
	slices.Sort(n.order)
	for _, name := range n.order {
		one := n.by[name]
		n.reasons.Add(one.reasons)
		if one.record != nil {
			one.record(n.reasons)
		}
		for _, d := range one.degradations.Items() {
			if d.Advisory {
				n.degradations.AddAdvisory(d.Kind, d.Detail, d.Impact)
			} else {
				n.degradations.Add(d.Kind, d.Detail, d.Impact)
			}
		}
	}
}
