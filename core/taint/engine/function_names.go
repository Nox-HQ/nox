package engine

import (
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// functionNames are the catalog's functions whose name programs also give to values, by
// language, with the modules that hold the function. JavaScript's fetch isn't one: a
// parameter called fetch is nearly always the function.
var functionNames = map[string]map[string][]string{
	"python": {"input": {"builtins", "__builtins__", "six.moves"}},
}

// within is the engine for one function: it knows which function names stand for a value there.
func (e *StructuralEngine) within(lang string, u *taint.Unit) *StructuralEngine {
	bound := map[string]bool{}
	for name := range functionNames[lang] {
		sets := func(st taint.Statement) bool { return st.Assigns == name }
		if slices.Contains(u.Params, name) || slices.ContainsFunc(u.Stmts, sets) {
			bound[name] = true
		}
	}
	if len(bound) == 0 && len(u.Imported) == 0 && len(u.QuoteImports) == 0 && !u.OwnNumbers && !u.RailsRequire && !u.RubyNumbers {
		return e
	}
	scoped := *e
	scoped.bound, scoped.imported, scoped.rebound, scoped.quoteImports = bound, u.Imported, u.Rebound, u.QuoteImports
	scoped.ownNumbers, scoped.railsRequire, scoped.rubyNumbers = u.OwnNumbers, u.RailsRequire, u.RubyNumbers
	return &scoped
}

// sourceRead is sourceForChain for a name that is read, not called. A function's name is a
// source then only where it means the function: map(input, …), but not a parameter called
// input and not node.input.
func (e *StructuralEngine) sourceRead(lang, chain string) (taint.Source, bool) {
	s, ok := e.sourceForChain(lang, chain)
	if !ok {
		return e.importedSource(lang, chain)
	}
	holders, function := functionNames[lang][s.Call]
	if !function {
		return s, ok
	}
	if in, found := e.importedSource(lang, chain); found {
		return in, true
	}
	if chain == s.Call {
		return s, !e.bound[s.Call]
	}
	return s, slices.Contains(holders, strings.TrimSuffix(chain, "."+s.Call))
}
