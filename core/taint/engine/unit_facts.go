package engine

import (
	"slices"

	"github.com/nox-hq/nox/core/taint"
)

// unitFacts are what a pass over a function asks for again and again, each looked up once.
type unitFacts struct {
	unit   *taint.Unit
	sets   map[string][]int // the statements that give a name its value
	starts map[int]int      // how many calls on a line start a program
	fixed  map[string]bool  // see fixedHere
	argv   map[string]bool  // see holdsArgv
}

func factsOf(unit *taint.Unit) *unitFacts {
	return &unitFacts{unit: unit, fixed: map[string]bool{}, argv: map[string]bool{}}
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

// startsPrograms is how many statements on a line start a program, with every call of one.
func (f *unitFacts) startsPrograms(line int) int {
	if f.starts == nil {
		f.starts = map[int]int{}
		for i := range f.unit.Stmts {
			st := &f.unit.Stmts[i]
			for call := range st.SinkArgs {
				if argvExec[canonicalSuffix(call)] {
					f.starts[st.Line]++
				}
			}
		}
	}
	return f.starts[line]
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

// listFrom reports whether a variable that is given what the functions named in from return
// only ever holds a program's arguments.
func (f *unitFacts) listFrom(name string, from []string, summaries map[string]*funcSummary) bool {
	holds, known := f.argv[name]
	if known {
		return holds
	}
	open := map[string]bool{}
	for _, function := range from {
		open[function] = true
	}
	holds = true
	for _, i := range f.setsOf(name) {
		st := &f.unit.Stmts[i]
		for _, call := range st.Calls {
			if _, asked := open[call]; asked && holds {
				holds, open[call] = givesArgv(f.unit, st, call, summaries), false
			}
		}
	}
	for _, unseen := range open {
		holds = holds && !unseen
	}
	f.argv[name] = holds
	return holds
}
