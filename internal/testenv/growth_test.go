package testenv

import (
	"testing"
	"time"
)

type failing struct {
	testing.TB
	failed bool
}

func (f *failing) Helper()               {}
func (f *failing) Errorf(string, ...any) { f.failed = true }

// Work that grows with the square is told from work that grows with the length.
func TestLinear(t *testing.T) {
	for name, tc := range map[string]struct {
		took func(n int) time.Duration
		want bool
	}{
		"linear":    {func(n int) time.Duration { return time.Duration(n) * time.Millisecond }, false},
		"quadratic": {func(n int) time.Duration { return time.Duration(n*n) * time.Millisecond }, true},
		"nothing":   {func(int) time.Duration { return 0 }, false},
	} {
		f := &failing{TB: t}
		Linear(f, 4, func(n int) func() { return func() { time.Sleep(tc.took(n)) } })
		if f.failed != tc.want {
			t.Errorf("%s: failed = %v, want %v", name, f.failed, tc.want)
		}
	}
}
