package testenv

import (
	"testing"
	"time"
)

// Linear checks that an input four times as long takes about four times as long, not
// sixteen times. It compares the machine with itself, so a slow one, the race detector or
// coverage don't matter; a fixed number of seconds is a claim about the machine. input
// prepares the work on n things and returns it, so that only the work is timed.
func Linear(t testing.TB, n int, input func(n int) func()) {
	t.Helper()
	small, large := input(n), input(4*n)
	var one, four time.Duration
	// The shortest of several runs is the one that was disturbed the least.
	for round := 1; round <= 9; round++ {
		one, four = shortest(one, small), shortest(four, large)
		if round >= 3 && four <= 8*max(one, time.Millisecond) {
			return
		}
	}
	t.Errorf("%d things took %v, and four times as many %v", n, one, four)
}

func shortest(before time.Duration, run func()) time.Duration {
	start := time.Now()
	run()
	took := max(time.Since(start), 1)
	if before == 0 {
		return took
	}
	return min(before, took)
}
