package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A name can get a value in many ways that no assignment shows: a loop, a parameter of a
// function value, a pattern, &name, ref name. Instead of listing them, wordUses lists the
// places in which a name is certainly only read. Any other place says that it may be set.

type wordUses struct {
	lang   lexctx.Lang
	code   string
	starts []int            // of the lines
	at     map[string][]int // by word
	units  []int            // the first line of each unit
	// references says that a function may set the variable it is handed.
	references bool
}

var (
	anyWord = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	// setsWord follows a name that gets a value there.
	setsWord = regexp.MustCompile(`^\s*(?::\s*[\w.<>\[\]?]+\s*)?[:+]?=(?:[^=>]|$)`)
	// readBehind stands behind a name that is read.
	readBehind = regexp.MustCompile(`^\s*(?:\+=?|%|\.\.|<>|[),;]|$|\n|[!=]==?|(?:&&|\|\|)(?:[^=]|$)|\{|:\s*(?:\n|$))|^\s+(?:and|or|is|in|not|then)\b`)
	// workedOn stands behind a value in brackets of its own: (url + path).
	workedOn   = regexp.MustCompile(`^\s*(?:\+|%|\.\.|[!=]=)`)
	memberCall = regexp.MustCompile(`^\s*\??\.\s*(?:searchParams\s*\.\s*)?\w+\s*(?:[(),;+]|$|\n)`)
	// begins and opens tell a list of parameters from one of arguments.
	beginsFunction = regexp.MustCompile(`\b(?:function|def|func|fun|fn|sub|lambda|catch|for|foreach)\b[^()\n]*$`)
	opensFunction  = regexp.MustCompile(`^\s*(?::\s*[\w.<>\[\]?]+\s*)?(?:=>|->|\{|=[^=])`) // or one that gets values: (a, b) = c
)

// readWord are the words before a name that is read.
var readWord = map[string]bool{"return": true, "await": true, "yield": true, "if": true, "elif": true, "elsif": true, "while": true, "unless": true, "and": true, "or": true, "not": true}

// conditionWord stands before brackets that only hold a condition, noCall before others that
// are no call: `with f() as (a, b)`.
var (
	conditionWord = map[string]bool{"if": true, "elif": true, "elsif": true, "elseif": true, "while": true, "unless": true, "switch": true}
	noCall        = map[string]bool{"as": true, "for": true, "async": true, "var": true, "let": true, "const": true, "val": true, "else": true, "in": true, "and": true, "or": true, "not": true}
)

// lastWord is the word that code ends in.
func lastWord(code string) string {
	return code[strings.LastIndexFunc(code, func(r rune) bool { return !isIdentRune(r) })+1:]
}

func isIdentRune(r rune) bool { return r < 128 && isIdentByte(byte(r)) }

// fixedTexts are the languages whose texts no method can change.
var fixedTexts = map[lexctx.Lang]bool{lexctx.LangJavaScript: true, lexctx.LangPython: true, lexctx.LangJava: true, lexctx.LangKotlin: true,
	lexctx.LangCSharp: true, lexctx.LangGo: true, lexctx.LangScala: true, lexctx.LangGroovy: true, lexctx.LangDart: true}

// labels are the languages in which f(name: value) hands value over.
var labels = map[lexctx.Lang]bool{lexctx.LangCSharp: true, lexctx.LangSwift: true, lexctx.LangPHP: true, lexctx.LangDart: true, lexctx.LangRuby: true, lexctx.LangGo: true}

func readWords(lang lexctx.Lang, units []taint.Unit, content []byte) *wordUses {
	w := &wordUses{lang: lang, code: string(lexctx.MaskNonCode(lang, content)), starts: lineStartsOf(content), at: map[string][]int{}}
	w.references = lang == lexctx.LangCPP || lang == lexctx.LangPHP && strings.Contains(w.code, "&$")
	for _, m := range anyWord.FindAllStringIndex(w.code, -1) {
		word := w.code[m[0]:m[1]]
		if lang != lexctx.LangJavaScript { // "$url" holds url
			for word != "" && word[0] == '$' {
				word, m[0] = word[1:], m[0]+1
			}
		}
		w.at[word] = append(w.at[word], m[0])
	}
	for i := range units {
		w.units = append(w.units, unitStart(&units[i]))
	}
	slices.Sort(w.units)
	return w
}

func unitStart(u *taint.Unit) int {
	if u.Line > 0 || len(u.Stmts) == 0 {
		return u.Line
	}
	return u.Stmts[0].Line
}

// lines returns the offsets between which a unit stands: up to the next one that begins
// behind its last statement.
func (w *wordUses) lines(u *taint.Unit) (from, to int) {
	from, to = 0, len(w.code)
	if u.FuncName == "" {
		return from, to
	}
	first, last := unitStart(u), 0
	for i := range u.Stmts {
		last = max(last, u.Stmts[i].Line)
	}
	if first > 0 && first <= len(w.starts) {
		from = w.starts[first-1]
	}
	if i, _ := slices.BinarySearch(w.units, last+1); i < len(w.units) && w.units[i] <= len(w.starts) {
		to = w.starts[w.units[i]-1]
	}
	return from, to
}

// onlyRead reports whether a name is set in so many places between two offsets, and reads it in all others.
func (w *wordUses) onlyRead(from, to int, name string, sets int) bool {
	if w.references {
		return false
	}
	all := w.at[name]
	i, _ := slices.BinarySearch(all, from)
	for ; i < len(all) && all[i] < to; i++ {
		before, behind := w.code[max(0, all[i]-48):all[i]], w.code[all[i]+len(name):min(len(w.code), all[i]+len(name)+80)]
		if setsWord.MatchString(behind) && !w.inBrackets(all[i]) {
			sets--
			continue
		}
		if !w.reads(before, behind, all[i]) {
			return false
		}
	}
	return sets == 0
}

func (w *wordUses) reads(before, behind string, at int) bool {
	if w.lang == lexctx.LangPHP || w.lang == lexctx.LangPerl {
		before = strings.TrimSuffix(before, "$") // part of the name
	}
	if strings.HasSuffix(before, "${") || strings.HasSuffix(before, "#{") || strings.HasSuffix(before, "$") {
		return true // in a text
	}
	if strings.HasSuffix(before, "{") && w.lang != lexctx.LangJavaScript && (strings.HasPrefix(behind, "}") || strings.HasPrefix(behind, ":")) {
		return true // f"{name}"
	}
	last := strings.TrimRight(before, " \t\r\n")
	begins := last == "" || strings.IndexByte(";{}", last[len(last)-1]) >= 0 || strings.Contains(before[len(last):], "\n")
	if begins && fixedTexts[w.lang] && memberCall.MatchString(behind) {
		return true
	}
	if last == "" {
		return false
	}
	switch end := last[len(last)-1]; {
	case strings.IndexByte("(,+=.!", end) >= 0, strings.HasSuffix(last, "&&"), strings.HasSuffix(last, "||"):
	case end == ':':
		if label := strings.TrimRight(last[:len(last)-1], " \t"); !labels[w.lang] || label == "" || !isIdentByte(label[len(label)-1]) {
			return false
		}
	case !isIdentByte(end) || len(last) == len(before) || !readWord[lastWord(last)]:
		return false
	}
	if !readBehind.MatchString(behind) && (!fixedTexts[w.lang] || !memberCall.MatchString(behind)) {
		return false
	}
	if last[len(last)-1] == '(' || last[len(last)-1] == ',' {
		return w.isArgument(at)
	}
	return true
}

// open is the offset of the bracket around an offset, -1 for none near it.
func (w *wordUses) open(at int) int {
	depth := 0
	for i := at - 1; i >= 0 && i > at-400; i-- {
		switch w.code[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func (w *wordUses) inBrackets(at int) bool {
	open := w.open(at)
	return open >= 0 && w.code[open] != '{'
}

// isArgument reports a name in the arguments of a call, not in a list of parameters.
func (w *wordUses) isArgument(at int) bool {
	open := w.open(at)
	if open < 0 || w.code[open] != '(' || beginsFunction.MatchString(w.code[max(0, open-80):open]) {
		return false
	}
	callee := strings.TrimRight(w.code[max(0, open-80):open], " \t")
	word := lastWord(callee)
	switch {
	case conditionWord[word]:
		return true
	case noCall[word], callee == "", word == "" && strings.IndexByte(")]>!?", callee[len(callee)-1]) < 0:
		// Brackets around an expression, or around names that get values.
		return w.code[open+1:at] == "" && workedOn.MatchString(w.code[at+len(anyWord.FindString(w.code[at:])):])
	}
	end := matchParen(w.code[open:min(len(w.code), open+4000)], 0)
	return end >= 0 && !opensFunction.MatchString(w.code[open+end+1:min(len(w.code), open+end+81)])
}
