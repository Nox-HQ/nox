// Package testtiming checks in tests that work grows with its input, without
// failing because the machine was slow for a moment.
package testtiming

import (
	"testing"
	"time"
)

// Time is measured as CPU time (Stopwatch): on a busy machine the clock counts what
// others do, and a short run is more often spared that than a long one.
//
// The two sizes are measured in turn, and the fastest time of each counts: a
// busy machine only ever adds time. A scan that grows too fast does so in every
// pair; a slow moment does not last through all of them. Two pairs are the
// least, as one slow run of the small input would hide a scan that grows too
// fast.
const maxPairs = 5

// Growth is what a test allows: large may take maxRatio times as long as small.
// Below Floor the clock says too little about the code, and any ratio passes.
type Growth struct {
	Small, Large int
	MaxRatio     int
	Floor        time.Duration
}

// Check runs scan, which does its work on an input of the given size and
// returns how long that took by a Stopwatch, and fails t when it still exceeds g after maxPairs.
func (g Growth) Check(t *testing.T, scan func(size int) time.Duration) {
	t.Helper()
	took, ok := g.measure(scan)
	for _, p := range took {
		t.Logf("%d KB %v, %d KB %v", g.Small/1000, p[0], g.Large/1000, p[1])
	}
	if !ok {
		t.Errorf("%d KB took more than %d times as long as %d KB, by the fastest of %d runs each", g.Large/1000, g.MaxRatio, g.Small/1000, len(took))
	}
}

// measure stops as soon as the fastest times are within the limits, after two
// pairs at the earliest.
func (g Growth) measure(scan func(size int) time.Duration) (took [][2]time.Duration, ok bool) {
	small, large := scan(g.Small), scan(g.Large)
	took = append(took, [2]time.Duration{small, large})
	for len(took) < maxPairs {
		s, l := scan(g.Small), scan(g.Large)
		took = append(took, [2]time.Duration{s, l})
		small, large = min(small, s), min(large, l)
		if large <= g.Floor || large <= time.Duration(g.MaxRatio)*small {
			return took, true
		}
	}
	return took, false
}
