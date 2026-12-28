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
	sum := 0
	add := func(times int) {
		for i := range times {
			sum += i
		}
	}
	for name, tc := range map[string]struct {
		work func(n int)
		want bool
	}{
		"linear":    {func(n int) { time.Sleep(time.Duration(n) * time.Millisecond) }, false},
		"quadratic": {func(n int) { time.Sleep(time.Duration(n*n) * time.Millisecond) }, true},
		// Far below a millisecond.
		"linear, quick":    {func(n int) { add(n * 1000) }, false},
		"quadratic, quick": {func(n int) { add(n * n * 1000) }, true},
	} {
		f := &failing{TB: t}
		Linear(f, 4, func(n int) func() { return func() { tc.work(n) } })
		if f.failed != tc.want {
			t.Errorf("%s: failed = %v, want %v", name, f.failed, tc.want)
		}
	}
	if sum == 0 {
		t.Error("nothing was added")
	}
}
