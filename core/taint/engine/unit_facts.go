package engine

import (
	"slices"

	"github.com/nox-hq/nox/core/taint"
)

// unitFacts are what a pass over a function asks for again and again, each looked up once.
type unitFacts struct {
	unit  *taint.Unit
	sets  map[string][]int // the statements that give a name its value
	fixed map[string]bool  // see fixedHere
}

func factsOf(unit *taint.Unit) *unitFacts {
	return &unitFacts{unit: unit, fixed: map[string]bool{}}
}

// setsOf are the statements that give name a value.
func (f *unitFacts) setsOf(name string) []int {
	if f.sets == nil {
		f.sets = map[string][]int{}
		for i := range f.unit.Stmts {
			if to := f.unit.Stmts[i].Assigns; to != "" {
				f.sets[to] = append(f.sets[to], i)
			}
		}
	}
	return f.sets[name]
}

// fixedHere reports a variable that the function only gives values without a name in them.
// A parameter also holds what the caller gives it.
func (f *unitFacts) fixedHere(name string) bool {
	fixed, known := f.fixed[name]
	if !known {
		at := f.setsOf(name)
		fixed = len(at) > 0 && !slices.Contains(f.unit.Params, name) && !slices.ContainsFunc(at, func(i int) bool {
			st := &f.unit.Stmts[i]
			return len(st.Reads)+len(st.Calls)+len(st.Chains) > 0 || st.FieldBinding
		})
		f.fixed[name] = fixed
	}
	return fixed
}
