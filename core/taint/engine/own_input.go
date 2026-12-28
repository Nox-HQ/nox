package engine

import (
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// Whoever starts a program can open the files it is given on its command line anyway
// (#1565), so that is worth less than a value someone else sends. Several values can go
// into one, and a tainted value keeps the name of one source only. So this is a claim
// about all of them: every source, every variable and every call of a statement has to
// be known to add nothing else.

// keepsOwn are calls, next to handingOnCalls, whose result depends on nothing but their
// arguments: no file, no request, no table.
var keepsOwn = map[string]bool{
	"Path": true, "PurePath": true, "abspath": true, "realpath": true, "resolve": true, "absolute": true, "expanduser": true,
	"normpath": true, "normalize": true, "basename": true, "dirname": true, "splitext": true, "with_suffix": true, "with_name": true,
	"Clean": true, "Abs": true, "Base": true, "Dir": true, "File": true, "Paths.get": true, "Path.of": true, "split": true, "len": true,
	"parse_args": true, "parse_known_args": true, "opts": true,
}

// ownStatement reports whether a statement works on nothing but own input.
func (e *StructuralEngine) ownStatement(lang string, given bool, unit *taint.Unit, st *taint.Statement, tainted map[string]taintInfo, summaries map[string]*funcSummary) bool {
	return e.ownSources(lang, st) && e.ownNames(lang, given, unit, st, st.Reads, tainted) &&
		!slices.ContainsFunc(st.Calls, func(c string) bool { return !e.ownCall(lang, c, summaries) })
}

// ownArguments reports the same of what a call in the statement is given.
func (e *StructuralEngine) ownArguments(lang string, given bool, unit *taint.Unit, st *taint.Statement, info taint.SinkArgInfo, tainted map[string]taintInfo, summaries map[string]*funcSummary) bool {
	names := info.TaintedArgVars
	if len(names) == 0 {
		names = st.Reads
	}
	texts := append(slices.Clone(info.PositionalArgs), info.ArgTexts...)
	for _, a := range info.KeywordArgs { // all of them have to be
		texts = append(texts, a)
	}
	// The call can be a source too: open(p) also gives what the file holds.
	return (len(texts) > 0 || e.ownSources(lang, st)) && e.ownNames(lang, given, unit, st, names, tainted) &&
		!slices.ContainsFunc(texts, func(t string) bool { return !e.ownText(lang, t, summaries) })
}

func (e *StructuralEngine) ownText(lang, code string, summaries map[string]*funcSummary) bool {
	own := true
	e.walkInlineSources(lang, code, func(s taint.Source, _ map[taint.VulnClass]bool) { own = own && s.Kind == taint.SourceArgv })
	return own && !slices.ContainsFunc(topLevelCalls(code), func(c callChain) bool {
		return !e.ownCall(lang, c.callee, summaries) || !e.ownText(lang, c.codeArgs, summaries)
	})
}

// ownSources reports that no source in the statement is one from outside.
func (e *StructuralEngine) ownSources(lang string, st *taint.Statement) bool {
	foreign := func(chain string) bool {
		if s, ok := e.sourceForChain(lang, chain); ok {
			return s.Kind != taint.SourceArgv
		}
		return false
	}
	return !slices.ContainsFunc(st.Chains, foreign) && !slices.ContainsFunc(st.Reads, foreign) &&
		!slices.ContainsFunc(st.Calls, foreign)
}

// ownNames reports that each of names is own input, or fixed by the function itself. What
// nothing is known about, such as a name out of an archive, is neither. given says that the
// caller judges the parameters.
func (e *StructuralEngine) ownNames(lang string, given bool, unit *taint.Unit, st *taint.Statement, names []string, tainted map[string]taintInfo) bool {
	return !slices.ContainsFunc(names, func(v string) bool {
		if ti, ok := tainted[v]; ok {
			return !ti.own
		}
		return (!given || !slices.Contains(unit.Params, v)) && !fixedHere(unit, v) && !e.onlyLeads(lang, st, v)
	})
}

// fixedHere reports a variable that the function only gives values without a name in them.
func fixedHere(unit *taint.Unit, name string) bool {
	set := false
	for i := range unit.Stmts {
		if st := &unit.Stmts[i]; st.Assigns == name {
			if len(st.Reads)+len(st.Calls)+len(st.Chains) > 0 || st.FieldBinding {
				return false
			}
			set = true
		}
	}
	return set
}

func (e *StructuralEngine) ownCall(lang, call string, summaries map[string]*funcSummary) bool {
	if _, ok := e.sourceForChain(lang, call); ok {
		return true // which one, ownSources asks
	}
	if sum := resolveLocalCallee(call, summaries); sum != nil {
		return !sum.returnsOthers && (sum.returnsSource == nil || sum.returnsSource.own)
	}
	return handsOn([]string{call}) || keepsOwn[call] || keepsOwn[call[strings.LastIndexByte(call, '.')+1:]]
}

// onlyLeads reports a name that the statement uses for nothing but what stands behind its
// dot, a function or a source: os in os.path.join(…), sys in sys.argv.
func (e *StructuralEngine) onlyLeads(lang string, st *taint.Statement, name string) bool {
	leads := false
	for _, c := range st.Calls {
		leads = leads || strings.HasPrefix(c+".", name+".")
	}
	for _, c := range st.Chains {
		if !strings.HasPrefix(c, name+".") && c != name {
			continue
		}
		_, source := e.sourceForChain(lang, c)
		if !source && !slices.ContainsFunc(st.Calls, func(call string) bool { return strings.HasPrefix(call+".", c+".") }) {
			return false
		}
		leads = true
	}
	return leads
}
