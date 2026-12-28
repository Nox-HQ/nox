package testenv

import (
	"testing"
	"time"
)

// Work that grows with the square is told from work that grows with the length. Nothing is
// measured here: the readings are made up, those of a machine that is disturbed, and of a
// clock that only moves in steps.
func TestLinear(t *testing.T) {
	const ms = time.Millisecond
	machines := map[string]struct{ step, enough time.Duration }{
		"fine":    {1, 5 * ms},
		"Windows": {15_625 * time.Microsecond, 100 * ms},
	}
	slow := map[string]func(run int) time.Duration{
		"never":              func(int) time.Duration { return 1 },
		"at first":           func(run int) time.Duration { return []time.Duration{1, 20}[min(1, 1/(run+1))] },
		"every other run":    func(run int) time.Duration { return []time.Duration{1, 9}[run%2] },
		"two of every four":  func(run int) time.Duration { return []time.Duration{9, 1, 1, 9}[run%4] },
		"two runs of three":  func(run int) time.Duration { return []time.Duration{9, 1, 5}[run%3] },
		"slower and slower":  func(run int) time.Duration { return 1 + time.Duration(run)/20 },
		"always, as by race": func(int) time.Duration { return 15 },
	}
	for name, m := range machines {
		for how, factor := range slow {
			for work := time.Microsecond; work <= 4*time.Second; work = work*3 + 7 {
				for part := range time.Duration(8) { // of a step, that have passed at the start
					for _, linear := range []bool{true, false} {
						now, run := part*m.step/8, 0
						reads := func(work time.Duration) func(int) time.Duration {
							return func(times int) time.Duration {
								from := now / m.step
								now += work * time.Duration(times) * factor(run)
								run++
								return (now/m.step - from) * m.step
							}
						}
						more := work * 4
						if !linear {
							more = work * 16
						}
						if _, _, ok := compare(reads(work), reads(more), m.enough); ok != linear {
							t.Fatalf("%s, slow %s, %v of work, linear %v: said %v", name, how, work, linear, ok)
						}
					}
				}
			}
		}
	}
}

// What can't be measured at all is not called slow.
func TestLinearNothingToMeasure(t *testing.T) {
	runs := 0
	nothing := func(int) time.Duration { runs++; return 0 }
	if _, _, ok := compare(nothing, nothing, time.Millisecond); !ok || runs > 40 {
		t.Errorf("ok = %v after %d runs", ok, runs)
	}
}
