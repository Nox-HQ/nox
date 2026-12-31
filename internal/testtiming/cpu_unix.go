//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package testtiming

import (
	"syscall"
	"time"
)

// cpuTime is the time that all threads of the process have run, in the program and in the
// system for it.
func cpuTime() (time.Duration, bool) {
	var used syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &used); err != nil {
		return 0, false
	}
	return time.Duration(used.Utime.Nano() + used.Stime.Nano()), true
}
