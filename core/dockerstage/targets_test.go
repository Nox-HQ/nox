package dockerstage

import (
	"slices"
	"testing"
)

func TestTargets(t *testing.T) {
	tests := []struct {
		name string
		uses [][]int
		want []int
	}{
		{"one stage", [][]int{nil}, []int{0}},
		{"builder copied into the final stage", [][]int{nil, {0}}, []int{1}},
		// build, prod (copies from build), test (built on nothing used later):
		// prod can be the --target although it is not last.
		{"a stage before the last", [][]int{nil, {0}, nil}, []int{1, 2}},
		{"the last stage is a target even when nothing else is", [][]int{nil, {0}, {1}}, []int{2}},
		{"a reference that is not an earlier stage", [][]int{{5, -1}, {1}}, []int{0, 1}},
	}
	for _, tt := range tests {
		if got := Targets(tt.uses); !slices.Equal(got, tt.want) {
			t.Errorf("%s: Targets = %v, want %v", tt.name, got, tt.want)
		}
	}
}
