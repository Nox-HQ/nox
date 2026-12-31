package testenv

import (
	"runtime"
	"testing"
	"time"

	"github.com/nox-hq/nox/internal/testtiming"
)

// Linear checks that an input four times as long takes about four times as long, not
// sixteen times. It compares the machine with itself, so a slow one, the race detector or
// coverage don't matter; a fixed number of seconds is a claim about the machine. It counts
// the CPU time of the process, so other programs don't matter either, but no other test may
// run beside it. input prepares the work on n things and returns it, so that only the work
// is timed.
func Linear(t testing.TB, n int, input func(n int) func()) {
	t.Helper()
	enough := 5 * time.Millisecond
	if runtime.GOOS == "windows" {
		enough = 100 * time.Millisecond // it counts CPU time in steps of 16 ms
	}
	one, four, ok := compare(took(input(n)), took(input(4*n)), enough)
	if !ok {
		t.Errorf("%d things took %v, and four times as many %v", n, one, four)
	}
}

// maxTimes is how often quick work is repeated at most.
const maxTimes = 1 << 20

// compare reports whether the large work takes at most eight times as long as the small one,
// and how long each takes. Both are given how often to do their work, and return how long
// that took. Quick work is repeated until it takes enough to be compared, and the shortest
// of several runs counts, as the one that was disturbed the least.
func compare(small, large func(times int) time.Duration, enough time.Duration) (one, four time.Duration, ok bool) {
	for times := 1; ; times *= 2 {
		last := times == maxTimes
		if one = small(times); one < enough && !last {
			continue
		}
		four = large(times)
		for round := 2; round <= 6; round++ {
			// In this order, four rounds see the small work at every place of a disturbance
			// that comes back with each second, third or fourth run.
			if round >= 3 && round <= 5 {
				four = min(four, large(times))
				one = min(one, small(times))
			} else {
				one = min(one, small(times))
				four = min(four, large(times))
			}
			if one < enough/2 && !last {
				break // only the first run was slow: this is not enough yet
			}
			if round >= 4 && four <= 8*one {
				return one / time.Duration(times), four / time.Duration(times), true
			}
		}
		if one >= enough/2 || last {
			return one / time.Duration(times), four / time.Duration(times), false
		}
	}
}

func took(run func()) func(times int) time.Duration {
	return func(times int) time.Duration {
		elapsed := testtiming.Stopwatch()
		for range times {
			run()
		}
		return elapsed()
	}
}
