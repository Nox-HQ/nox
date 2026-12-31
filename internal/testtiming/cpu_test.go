package testtiming

import (
	"testing"
	"time"
)

// Waiting, as for a CPU that others use, is no work.
func TestStopwatchCountsWork(t *testing.T) {
	if _, ok := cpuTime(); !ok {
		t.Skip("the system doesn't tell the CPU time")
	}
	const wait = 300 * time.Millisecond
	elapsed := Stopwatch()
	time.Sleep(wait)
	if d := elapsed(); d > wait/2 {
		t.Errorf("%v counted for waiting %v", d, wait)
	}
	elapsed = Stopwatch()
	n := 0
	for elapsed() < 50*time.Millisecond { // would not end if work didn't count
		for i := range 1_000_000 {
			n += i % 3
		}
	}
	if n == 0 {
		t.Error("no work done")
	}
}
