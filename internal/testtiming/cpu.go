package testtiming

import "time"

// Stopwatch starts to measure, and returns what tells how long the work has taken since.
// That is the CPU time of the process, so that other programs on the machine don't count;
// only where the system doesn't tell it, it is the time on the clock.
func Stopwatch() (elapsed func() time.Duration) {
	if from, ok := cpuTime(); ok {
		return func() time.Duration {
			now, _ := cpuTime()
			return now - from
		}
	}
	from := time.Now()
	return func() time.Duration { return time.Since(from) }
}
