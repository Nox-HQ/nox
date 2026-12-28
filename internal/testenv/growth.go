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
	small, large := input(n), input(4*n)
	// Quick work is repeated until it takes long enough to be compared.
	times := 1
	for times < 1<<20 && took(times, small) < enough() {
		times *= 2
	}
	// The shortest of several runs is the one that was disturbed the least.
	one, four := took(times, small), took(times, large)
	for round := 2; round <= 6; round++ {
		one, four = min(one, took(times, small)), min(four, took(times, large))
		if round >= 3 && four <= 8*one {
			return
		}
	}
	t.Errorf("%d things took %v, and four times as many %v", n, one/time.Duration(times), four/time.Duration(times))
}

// enough is what can be compared. Windows counts CPU time in steps of 16 ms.
func enough() time.Duration {
	if runtime.GOOS == "windows" {
		return 50 * time.Millisecond
	}
	return 2 * time.Millisecond
}

func took(times int, run func()) time.Duration {
	elapsed := testtiming.Stopwatch()
	for range times {
		run()
	}
	return elapsed()
}
