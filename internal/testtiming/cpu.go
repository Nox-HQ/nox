package testtiming

import "time"

// Stopwatch starts to measure, and returns what tells how long the work has taken since.
// That is the CPU time of the process, so that other programs on the machine don't count;
// only where the system doesn't tell it, it is the time on the clock.
func Stopwatch() (elapsed func() time.Duration) {
	start := time.Now()
	from, counts := cpuTime()
	return func() time.Duration {
		if now, ok := cpuTime(); ok && counts {
			return now - from
		}
		return time.Since(start)
	}
}
