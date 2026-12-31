//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package testtiming

import "time"

func cpuTime() (time.Duration, bool) { return 0, false }
