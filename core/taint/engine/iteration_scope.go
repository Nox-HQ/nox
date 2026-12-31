package engine

import (
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// An iteration unit visits each statement once. It saves only the names each
// scope declares, checks or writes through a capture.
type iterationScope struct {
	merge    func(old, updated taintInfo) taintInfo
	events   []taint.ScopeEvent
	frames   []iterationFrame
	closures []map[string]iterationUndo
	loops    []map[string]iterationUndo
	undo     []iterationUndo
	writes   map[string]iterationWrite
	hosts    map[taint.CheckOffset][]taint.HostAllowlist
	values   map[taint.CheckOffset][]taint.FixedValue
}

type iterationFrame struct {
	start int
	kind  taint.ScopeEventKind
}

type iterationWrite struct {
	at       int // statement index plus one
	strongAt int // last unconditional write
	count    int
	function int // callback depth at declaration
	loop     int // loop depth at declaration
}

type iterationUndo struct {
	name    string
	value   taintInfo
	write   iterationWrite
	binding bool
	was     bool
}

func (e *StructuralEngine) scopeOf(unit *taint.Unit) *iterationScope {
	if unit.IterationScopes == nil {
		return nil
	}
	s := &iterationScope{
		merge:  e.weakMerge,
		events: unit.IterationScopes, writes: map[string]iterationWrite{},
		hosts:  make(map[taint.CheckOffset][]taint.HostAllowlist, len(unit.HostAllowlists)),
		values: make(map[taint.CheckOffset][]taint.FixedValue, len(unit.FixedValues)),
	}
	for _, h := range unit.HostAllowlists {
		s.hosts[h.Offset] = append(s.hosts[h.Offset], h)
	}
	for _, v := range unit.FixedValues {
		s.values[v.Offset] = append(s.values[v.Offset], v)
	}
	return s
}

func (s *iterationScope) before(i int, unit *taint.Unit, state map[string]taintInfo) {
	for len(s.events) > 0 && s.events[0].Before == i {
		event := s.events[0]
		s.events = s.events[1:]
		switch event.Kind {
		case taint.ScopeEnter, taint.ScopeEnterFunction, taint.ScopeEnterLoop:
			s.frames = append(s.frames, iterationFrame{len(s.undo), event.Kind})
			switch event.Kind {
			case taint.ScopeEnterFunction:
				s.closures = append(s.closures, nil)
			case taint.ScopeEnterLoop:
				s.loops = append(s.loops, nil)
			}
		case taint.ScopeLeave:
			s.leave(state)
		case taint.ScopeDeclare:
			previous, found := state[event.Name]
			s.undo = append(s.undo, iterationUndo{event.Name, previous, s.writes[event.Name], true, found})
			delete(state, event.Name)
			s.writes[event.Name] = iterationWrite{at: i + 1, function: len(s.closures), loop: len(s.loops)}
		case taint.ScopeCheck:
			s.check(event.Offset, unit, state)
		}
	}
}

func (s *iterationScope) leave(state map[string]taintInfo) {
	frame := s.frames[len(s.frames)-1]
	s.frames = s.frames[:len(s.frames)-1]
	for i := len(s.undo) - 1; i >= frame.start; i-- {
		s.restore(&s.undo[i], state)
	}
	s.undo = s.undo[:frame.start]
	switch frame.kind {
	case taint.ScopeEnterFunction:
		last := len(s.closures) - 1
		for _, old := range s.closures[last] {
			s.restore(&old, state)
		}
		s.closures = s.closures[:last]
	case taint.ScopeEnterLoop:
		last := len(s.loops) - 1
		for _, old := range s.loops[last] {
			s.mergeValue(&old, state)
		}
		s.loops = s.loops[:last]
	}
}

func (s *iterationScope) restore(u *iterationUndo, state map[string]taintInfo) {
	if u.binding {
		if u.write.at == 0 {
			delete(s.writes, u.name)
		} else {
			s.writes[u.name] = u.write
		}
	} else if write := s.writes[u.name]; write != u.write {
		if write.strongAt <= u.write.at {
			s.mergeValue(u, state)
		}
		return
	}
	if u.was {
		state[u.name] = u.value
	} else {
		delete(state, u.name)
	}
}

// A loop or branch may be skipped, leaving the value it had on entry.
func (s *iterationScope) mergeValue(old *iterationUndo, state map[string]taintInfo) {
	if current, tainted := state[old.name]; tainted {
		state[old.name] = s.merge(old.value, current)
	} else {
		state[old.name] = old.value
	}
}

// Keep the entry value of any capture touched by the current callback. A check
// can change the view of a capture before the callback first writes it.
func (s *iterationScope) remember(name string, state map[string]taintInfo) {
	depth := len(s.closures)
	write := s.writes[name]
	if depth <= write.function {
		return
	}
	value, found := state[name]
	s.closures[depth-1] = saveIterationValue(s.closures[depth-1], iterationUndo{name, value, write, true, found})
}

func saveIterationValue(saved map[string]iterationUndo, old iterationUndo) map[string]iterationUndo {
	if saved == nil {
		saved = map[string]iterationUndo{}
	}
	if _, exists := saved[old.name]; !exists {
		saved[old.name] = old
	}
	return saved
}

func (s *iterationScope) check(offset taint.CheckOffset, unit *taint.Unit, state map[string]taintInfo) {
	for _, check := range s.values[offset] {
		if t, found := state[check.Var]; found {
			s.remember(check.Var, state)
			s.undo = append(s.undo, iterationUndo{name: check.Var, value: t, write: s.writes[check.Var], was: true})
			delete(state, check.Var)
		}
	}
	for _, check := range s.hosts[offset] {
		if check.Folder != "" {
			if _, tainted := state[check.Folder]; !tainted {
				s.clearClass(check.Var, taint.VulnPathTraversal, state)
			}
			continue
		}
		s.clearClass(check.Var, taint.VulnSSRF, state)
		if write := s.writes[check.Var]; check.Parsed && write.count == 1 {
			st := &unit.Stmts[write.at-1]
			// A check also covers the original text if that same variable
			// was the whole parser input and has kept its value.
			m := parsedFrom.FindStringSubmatch(strings.TrimRight(strings.TrimSpace(st.Expr), "; \t"))
			if len(m) == 2 && !st.Conditional {
				name := strings.TrimSpace(m[1])
				if slices.Contains(st.Reads, name) && s.writes[name].at < write.at {
					s.clearClass(name, taint.VulnSSRF, state)
				}
			}
		}
	}
}

func (s *iterationScope) assigned(st *taint.Statement, i int, state map[string]taintInfo) {
	name := st.Assigns
	s.remember(name, state)
	write := s.writes[name]
	if last := len(s.loops) - 1; last >= write.loop && write.function == len(s.closures) {
		if value, found := state[name]; found {
			s.loops[last] = saveIterationValue(s.loops[last], iterationUndo{name: name, value: value, write: write, was: true})
		}
	}
	write.at, write.count = i+1, write.count+1
	if !st.Conditional {
		write.strongAt = write.at
	}
	s.writes[name] = write
}

func (s *iterationScope) clearClass(name string, class taint.VulnClass, state map[string]taintInfo) {
	if t, ok := state[name]; ok && !t.cleared[class] {
		s.remember(name, state)
		s.undo = append(s.undo, iterationUndo{name: name, value: t, write: s.writes[name], was: true})
		state[name] = withClass(t, class, true)
	}
}
