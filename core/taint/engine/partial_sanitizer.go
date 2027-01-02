package engine

import (
	"math"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// A partial sanitizer is one the catalog marks requires_guard: a canonicalizer
// such as filepath.Clean, os.path.realpath or path.resolve. Canonicalizing does
// not contain a path — Clean("../../etc/passwd") is still "../../etc/passwd" —
// it only makes the allow-base check that follows it sound. So its classes are
// cleared on a variable only when a check (catalog "checks": strings.HasPrefix,
// startswith, startsWith, …) reads that variable in a branch condition of the
// same function, at or after the line that produced it.
//
// The canonicalizer only has to appear in the statement that produced the
// variable, not strictly around the source: `Paths.get(src).normalize()` chains
// it after, and the check on the result is the defence either way.
//
// Within one function and without a CFG, "a check reads it" is the evidence
// available: it does not prove the check refuses on every path, only that the
// author paired the canonicalizer with one. That is the pairing the catalog
// notes have always required, now enforced instead of assumed.

// checkIndex records, per vuln class, the variables a check reads and the
// lines it reads them on.
type checkIndex map[taint.VulnClass]map[string][]checkUse

// checkUse is one check, with what is known of the if it stands in.
type checkUse struct {
	line  int
	scope *taint.CheckScope
}

// partialClasses returns the classes the statement's calls would clear only as
// partial sanitizers.
func (e *StructuralEngine) partialClasses(lang string, calls []string) map[taint.VulnClass]bool {
	out := map[taint.VulnClass]bool{}
	for _, rawCall := range calls {
		for _, key := range suffixKeys(rawCall) {
			found := false
			for _, class := range allVulnClasses {
				if e.cat.IsPartialSanitizer(lang, key, class) {
					out[class] = true
					found = true
				}
			}
			if found {
				break
			}
		}
	}
	return out
}

// checkedValues indexes the checks in a unit. Branch conditions arrive as
// Guards from the extractors that keep conditions out of Stmts; Python's
// recognizer emits a condition as an ordinary statement, so Stmts are indexed
// too. Only calls the catalog lists as checks count, so an ordinary statement
// contributes nothing unless it is one.
func (e *StructuralEngine) checkedValues(lang string, unit *taint.Unit) checkIndex {
	idx := checkIndex{}
	scopes := make(map[int]*taint.CheckScope, len(unit.CheckScopes))
	for i := range unit.CheckScopes {
		scopes[unit.CheckScopes[i].Line] = &unit.CheckScopes[i]
	}
	add := func(line int, calls, reads []string) {
		for _, rawCall := range calls {
			classes := e.checkClasses(lang, rawCall)
			if len(classes) == 0 {
				continue
			}
			vars := append([]string(nil), reads...)
			// A method check reads its receiver: p.startswith(base).
			if dot := strings.IndexByte(rawCall, '.'); dot > 0 {
				vars = append(vars, rawCall[:dot])
			}
			for _, class := range classes {
				// Iteration folder checks use offset and scope events. A line
				// span could clear the condition itself or leak past a callback.
				if unit.IterationScopes != nil && lang == "javascript" && class == taint.VulnPathTraversal &&
					strings.HasSuffix(rawCall, ".startsWith") {
					continue
				}
				if idx[class] == nil {
					idx[class] = map[string][]checkUse{}
				}
				for _, v := range vars {
					if have := idx[class][v]; len(have) == 0 || have[len(have)-1].line != line { // a guard can be a statement as well
						idx[class][v] = append(idx[class][v], checkUse{line, scopes[line]})
					}
				}
			}
		}
	}
	for _, g := range unit.Guards {
		add(g.Line, g.Calls, g.Reads)
	}
	for _, st := range unit.Stmts {
		add(st.Line, st.Calls, st.Reads)
	}
	return idx
}

// checkClasses returns the classes a call completes as a check (by suffix
// match, first matching suffix wins, like sanitizer resolution).
func (e *StructuralEngine) checkClasses(lang, rawCall string) []taint.VulnClass {
	var out []taint.VulnClass
	for _, key := range suffixKeys(rawCall) {
		for _, class := range allVulnClasses {
			if e.cat.IsCheck(lang, key, class) {
				out = append(out, class)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return out
}

// admit adds to cleared each candidate class that a check covers for v, which the
// statement at line canonicalizes from reads, and to checkedAt the lines it covers.
func (idx checkIndex) admit(cleared map[taint.VulnClass]bool, checkedAt map[taint.VulnClass][]lineSpan, v string, line int, reads []string, candidates map[taint.VulnClass]bool) {
	for class := range candidates {
		if spans := idx.spans(class, v, line, reads); len(spans) > 0 && !cleared[class] {
			cleared[class] = true
			checkedAt[class] = spans
		}
	}
}

// spans are the lines the checks for class that read v at or after line cover.
func (idx checkIndex) spans(class taint.VulnClass, v string, line int, reads []string) []lineSpan {
	var out []lineSpan
	for _, use := range idx[class][v] {
		if use.line < line || use.scope != nil && use.scope.Useless {
			continue
		}
		s := lineSpan{use.line, math.MaxInt}
		// An if about the value itself, or what it is made of, leaves none unchecked.
		if in := use.scope; in != nil && in.From >= line && in.From > 0 && !containsWord(in.Within, v) &&
			!slices.ContainsFunc(reads, func(r string) bool { return containsWord(in.Within, r) }) {
			s.until = in.Until
		}
		if use.scope != nil && use.scope.Inside > 0 {
			s.until = use.scope.Inside
		}
		out = append(out, s)
	}
	return out
}
