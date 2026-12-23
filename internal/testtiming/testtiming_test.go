package testtiming

import (
	"testing"
	"time"
)

func TestGrowthMeasure(t *testing.T) {
	const ms = time.Millisecond
	g := Growth{Small: 1, Large: 4, MaxRatio: 8, Floor: 200 * ms}
	quadratic := func(size int) time.Duration { return time.Duration(size*size) * 100 * ms }
	linear := func(size int) time.Duration { return time.Duration(size) * 100 * ms }

	// slow makes runs from to to, counted from 1, of one size 50 times slower.
	slow := func(scan func(int) time.Duration, size, from, to int) func(int) time.Duration {
		run := 0
		return func(n int) time.Duration {
			if n == size {
				run++
				if run >= from && run <= to {
					return 50 * scan(n)
				}
			}
			return scan(n)
		}
	}
	cases := []struct {
		name  string
		scan  func(int) time.Duration
		pairs int
		ok    bool
	}{
		{"linear", linear, 2, true},
		{"quadratic", quadratic, 5, false},
		{"quadratic, first small run slow", slow(quadratic, g.Small, 1, 1), 5, false},
		{"quadratic, second small run slow", slow(quadratic, g.Small, 2, 2), 5, false},
		{"linear, first small run slow", slow(linear, g.Small, 1, 1), 2, true},
		{"linear, first large run slow", slow(linear, g.Large, 1, 1), 2, true},
		{"linear, second large run slow", slow(linear, g.Large, 2, 2), 2, true},
		{"linear, all large runs slow but the last", slow(linear, g.Large, 1, 4), 5, true},
		{"linear, all large runs slow", slow(linear, g.Large, 1, 5), 5, false},
		{"exactly at the limit", func(size int) time.Duration {
			return map[int]time.Duration{1: 100 * ms, 4: 800 * ms}[size]
		}, 2, true},
		{"just over the limit", func(size int) time.Duration {
			return map[int]time.Duration{1: 100 * ms, 4: 801 * ms}[size]
		}, 5, false},
		{"too short to judge", func(size int) time.Duration {
			return map[int]time.Duration{1: ms, 4: 200 * ms}[size]
		}, 2, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			took, ok := g.measure(tc.scan)
			if ok != tc.ok || len(took) != tc.pairs {
				t.Errorf("ok = %v after %d pairs, want %v after %d", ok, len(took), tc.ok, tc.pairs)
			}
		})
	}
}

// The sizes are measured in turn, so a slow stretch covers both.
func TestGrowthMeasuresInTurn(t *testing.T) {
	var sizes []int
	Growth{Small: 1, Large: 4, MaxRatio: 1}.measure(func(size int) time.Duration {
		sizes = append(sizes, size)
		return time.Duration(size)
	})
	if len(sizes) != 2*maxPairs {
		t.Fatalf("%d measurements, want %d", len(sizes), 2*maxPairs)
	}
	for i, size := range sizes {
		if want := []int{1, 4}[i%2]; size != want {
			t.Fatalf("measurement %d has size %d, want %d: %v", i, size, want, sizes)
		}
	}
}
