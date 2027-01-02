package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A number holds no line break, so it forges no line of a log. That is said here and not
// in the catalog, whose entries clear a value once any part of it went through the call:
// Number(v) || v is still the text.

// numberCalls are the functions of a language that always return a number.
var numberCalls = map[string]*regexp.Regexp{
	"python":     regexp.MustCompile(`\b(int|float)\s*\(`),
	"javascript": regexp.MustCompile(`\b(Number|parseInt|parseFloat|Number\.parseInt|Number\.parseFloat)\s*\(`),
}

// toCharacter makes a character of a number, a line break of 10. In a file that does so
// anywhere, no number counts as one.
var toCharacter = map[lexctx.Lang]*regexp.Regexp{
	lexctx.LangPython:     regexp.MustCompile(`\bchr\b|\bbytes\(|\bbytearray\(|%\d*c|:\w*c\}`),
	lexctx.LangJavaScript: regexp.MustCompile(`\bfrom(?:CharCode|CodePoint)\b|\bBuffer\.from\(\s*\[`),
}

// ownNumber finds a name of numberCalls that a file gives a meaning: function Number(v),
// from own import int, const { parseInt } = own. In doubt it counts as given.
var ownNumber = map[lexctx.Lang]*regexp.Regexp{
	lexctx.LangPython: regexp.MustCompile(`(?m)\b(?:def|class|as|for)\s+(int|float)\b|^\s*(?:from\s.*\bimport\b.*|import\s.*)\b(int|float)\b|^\s*(int|float)\s*=[^=]|` +
		`^\s*(int|float)\s*,?\s*$|\bdef\s+\w+\((?:[^)]*,)?\s*(int|float)\s*[,=)]`),
	lexctx.LangJavaScript: regexp.MustCompile(`\b(?:function\s*\*?|class|const|let|var|as|import)\s*(Number|parseInt|parseFloat)\b|` +
		`[{,]\s*(Number|parseInt|parseFloat)\s*[,}]|:\s*(Number|parseInt|parseFloat)\s*[,}]?[^{}()]*\}\s*=|\b(Number|parseInt|parseFloat)\s*=[^=]`),
	// Any place but a call: def Float(v), define_method(:Float), alias Float raw.
	lexctx.LangRuby: regexp.MustCompile(`\bdef\s+(?:\w+\s*\.\s*)?Float\b|:["']?Float\b|\balias\s+Float\b|["']Float["']`),
}

func attachOwnNumbers(units []taint.Unit, lang lexctx.Lang, content []byte) {
	names := ownNumber[lang]
	if lang == lexctx.LangRuby {
		workcount.Add(workcount.Rescan, len(content))
		own := names.Match(content)
		for i := range units {
			units[i].OwnNumbers = own
		}
		return
	}
	if names == nil || !names.Match(content) && !toCharacter[lang].Match(content) ||
		!toCharacter[lang].Match(content) && !names.MatchString(blanked(content, lexctx.Classify(lang, content), true)) {
		return
	}
	for i := range units {
		units[i].OwnNumbers = true
	}
}

// withoutNumbers is code with each call that makes a number blanked, and whether there
// was one. A function of the file or an import under such a name makes none.
func (e *StructuralEngine) withoutNumbers(lang, code string, summaries map[string]*funcSummary) (string, bool) {
	calls := numberCalls[lang]
	if calls == nil || e.ownNumbers || len(code) > besideLimit || !calls.MatchString(code) {
		return code, false
	}
	var ends map[int]int
	out := []byte(code)
	found := false
	for from := 0; ; {
		m := calls.FindStringSubmatchIndex(code[from:])
		if m == nil {
			return string(out), found
		}
		start, open := from+m[0], from+m[1]-1
		from = open + 1
		name, _, _ := strings.Cut(code[start:open], ".")
		name = strings.TrimSpace(name)
		if before := strings.TrimRight(code[:start], anyBlank); strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "...") ||
			start > 0 && isIdentPart(code[start-1]) || resolveLocalCallee(name, summaries) != nil {
			continue
		}
		if ends == nil {
			ends = bracketEnds(code)
		}
		if ends[open] == 0 {
			continue // not closed
		}
		found = true
		for i := start; i < ends[open]; i++ {
			out[i] = ' '
		}
		from = ends[open]
	}
}

// withoutHarmless is code with each part blanked that can do no harm of class, whatever
// goes into it, and whether there was one: a number in a log, a quoted list in a command.
func (e *StructuralEngine) withoutHarmless(lang, code string, class taint.VulnClass, summaries map[string]*funcSummary) (string, bool) {
	switch class {
	case taint.VulnLogInjection:
		return e.withoutNumbers(lang, code, summaries)
	case taint.VulnCommandInjection:
		return e.withoutQuotedLists(lang, code)
	case taint.VulnSQLInjection:
		if lang == "ruby" {
			return e.withoutRubyNumbers(code)
		}
	}
	return code, false
}

var rubyFloat = regexp.MustCompile(`^\s*Float\(`)

// withoutRubyNumbers is Ruby code with each #{Float(v)} and each #{v.map(&:to_i).join(", ")}
// blanked: what stands there is a number, or numbers with a fixed text between them, or the
// program stops. Nothing else may stand in the braces: Float(v) rescue v is still the text.
func (e *StructuralEngine) withoutRubyNumbers(code string) (string, bool) {
	if len(code) > besideLimit || !strings.Contains(code, "#{") {
		return code, false
	}
	ends := bracketEnds(code)
	out, found := []byte(code), false
	for from := 0; ; {
		next := strings.Index(code[from:], "#{")
		if next < 0 {
			return string(out), found
		}
		start := from + next + len("#{")
		from = start
		end := ends[start-1]
		if end == 0 {
			continue
		}
		number := !e.ownNumbers && onlyFloat(code, start, end-1, ends)
		if !number && (!e.rubyNumbers || !joinsNumbers(code[start:end-1])) {
			continue
		}
		found = true
		for i := start; i < end-1; i++ {
			out[i] = ' '
		}
		from = end
	}
}

// onlyFloat reports a call of Float that is all of code from start to end.
func onlyFloat(code string, start, end int, ends map[int]int) bool {
	m := rubyFloat.FindStringIndex(code[start:end])
	if m == nil {
		return false
	}
	behind := ends[start+m[1]-1]
	return behind > 0 && behind <= end && strings.Trim(code[behind:end], anyBlank) == ""
}

// harmlessInCall reports whether v goes into the arguments of a call only in such a part.
// With v empty it is about a source that stands in the arguments itself.
func (e *StructuralEngine) harmlessInCall(lang string, info taint.SinkArgInfo, v string, class taint.VulnClass, summaries map[string]*funcSummary) bool {
	if class == taint.VulnCommandInjection && unsafeAround(info.Text) {
		return false
	}
	args := slices.Clone(info.PositionalArgs)
	for _, arg := range info.KeywordArgs {
		args = append(args, arg)
	}
	code := strings.Join(args, ",")
	rest, found := e.withoutHarmless(lang, code, class, summaries)
	if !found {
		return false
	}
	if v == "" {
		return !e.holdsSource(lang, code, rest, summaries)
	}
	return holdsWord(code, v) && !holdsWord(rest, v)
}

// numberForLog reports whether what st assigns holds a tainted value only as a number.
func (e *StructuralEngine) numberForLog(lang string, st *taint.Statement, tainted map[string]taintInfo, summaries map[string]*funcSummary) bool {
	rest, found := e.withoutNumbers(lang, st.Expr, summaries)
	if !found || e.holdsSource(lang, st.Expr, rest, summaries) {
		return false
	}
	return !slices.ContainsFunc(st.Reads, func(v string) bool {
		ti, ok := tainted[v]
		return ok && !ti.clears(taint.VulnLogInjection, st.Line) && (!holdsWord(st.Expr, v) || holdsWord(rest, v))
	})
}

// calledName is a name with a bracket behind it.
var calledName = regexp.MustCompile(`(\bnew\s+)?([\w$.]+)\s*\(`)

// holdsSource reports whether rest, which is code without its harmless parts, reads a source:
// itself, in a function of the file, or in one that nothing is known of. A call that was
// given such a part and nothing else, as str(int(v)), reads none.
func (e *StructuralEngine) holdsSource(lang, code, rest string, summaries map[string]*funcSummary) (found bool) {
	var ends map[int]int
	for _, m := range calledName.FindAllStringSubmatchIndex(rest, -1) {
		name := rest[m[4]:m[5]]
		if sum := resolveLocalCallee(name, summaries); sum != nil {
			if sum.returnsSource != nil {
				return true
			}
			continue
		}
		if ends == nil {
			ends = bracketEnds(rest)
		}
		open, end := m[1]-1, ends[m[1]-1]
		if end == 0 || aName.MatchString(rest[open:end]) {
			return true // it is given something else
		}
		if rest[open:end] == code[open:end] && m[2] < 0 && !strings.Contains(name, ".") {
			return true // no number: raw(), but not new Date() or now.toISOString()
		}
	}
	e.walkInlineSources(lang, rest, quoteArgument{}, func(taint.Source, map[taint.VulnClass]bool) { found = true })
	return found
}

// holdsWord reports whether name stands in code as a word of its own.
func holdsWord(code, name string) bool {
	for i := 0; ; i++ {
		next := strings.Index(code[i:], name)
		if next < 0 {
			return false
		}
		if i += next; wordAt(code, name, i) {
			return true
		}
	}
}
