package testtiming

import (
	"syscall"
	"time"
)

// cpuTime is the time that all threads of the process have run, in the program and in the
// system for it.
func cpuTime() (time.Duration, bool) {
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0, false
	}
	var created, exited, system, program syscall.Filetime
	if err := syscall.GetProcessTimes(process, &created, &exited, &system, &program); err != nil {
		return 0, false
	}
	// Not Filetime.Nanoseconds: that is a date, and these are durations, in steps of 100 ns.
	length := func(t syscall.Filetime) time.Duration {
		return time.Duration(int64(t.HighDateTime)<<32|int64(t.LowDateTime)) * 100
	}
	return length(system) + length(program), true
}
