package csvinject

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// Limits on what one file can cost. They count bytes and functions, never
// time, so the same file always gives the same answer.
const (
	maxRow       = 8 << 10  // a row's arguments
	maxBody      = 64 << 10 // a function's text
	maxFunctions = 400      // functions examined in one file
	maxWildcards = 100      // modules imported whole, each tried for a name
)

// file is one source file that mentions CSV or tests for formula characters,
// with what is looked up in it many times found once.
type file struct {
	path string
	lang lexctx.Lang
	raw  []byte
	code string // comments and strings blanked
	view string // comments blanked

	braces     []brace
	defs       []def
	inner      []boundary       // the innermost brace or def, by offset
	statements []int            // lines that start in the first column
	idents     map[string][]int // where each name stands in code
	csvAt      []int            // where the file says CSV
	imports    map[string]imported
	aliases    map[string][]string // the local names of an imported one
	wildcards  []string            // the modules and classes imported whole

	facts    map[int]*facts
	callers  map[string]callerFact
	builds   map[string]bool
	declared map[string]bool
}

type brace struct {
	open, end, parent int
	resolved          bool
	fn                span
	found             bool
}

// boundary is an offset from which on the innermost brace or def is another
// one, or none (-1).
type boundary struct{ at, inner int }

// innermost returns the index of the brace or def that at stands in, or -1.
func (f *file) innermost(at int) int {
	i := sort.Search(len(f.inner), func(i int) bool { return f.inner[i].at > at }) - 1
	if i < 0 {
		return -1
	}
	return f.inner[i].inner
}

type def struct{ start, body, end, name0, name1 int }

// facts are what is asked of a function more than once.
type facts struct{ local, neutral, text bool }

type callerFact struct {
	at     int
	called bool
}

func newFile(path string, lang lexctx.Lang, raw []byte) *file {
	f := &file{
		path: path, lang: lang, raw: raw,
		code: string(lexctx.MaskNonCode(lang, raw)), view: withoutComments(lang, raw),
		idents: map[string][]int{}, facts: map[int]*facts{}, callers: map[string]callerFact{}, builds: map[string]bool{}, declared: map[string]bool{}, imports: map[string]imported{}, aliases: map[string][]string{},
	}
	for _, m := range identRe.FindAllStringIndex(f.code, -1) {
		name := f.code[m[0]:m[1]]
		f.idents[name] = append(f.idents[name], m[0])
	}
	for _, m := range csvRe.FindAllStringIndex(f.view, -1) {
		f.csvAt = append(f.csvAt, m[0])
	}
	for at := 0; at < len(f.code); at = lineEnd(f.code, at) + 1 {
		if startsStatement(f.code[at:]) {
			f.statements = append(f.statements, at)
		}
	}
	f.readImports()
	if indented(lang) {
		f.indexDefs()
	} else {
		f.indexBraces()
	}
	return f
}

func indented(lang lexctx.Lang) bool { return lang == lexctx.LangPython || lang == lexctx.LangRuby }

func (f *file) indexBraces() {
	current := -1
	for i := 0; i < len(f.code); i++ {
		switch f.code[i] {
		case '{':
			f.braces = append(f.braces, brace{open: i, end: len(f.code), parent: current})
			current = len(f.braces) - 1
			f.inner = append(f.inner, boundary{i + 1, current})
		case '}':
			if current >= 0 {
				f.braces[current].end = i
				current = f.braces[current].parent
				f.inner = append(f.inner, boundary{i + 1, current})
			}
		}
	}
}

func (f *file) indexDefs() {
	var open []int
	leave := func(at int) { // the defs that end by at
		for len(open) > 0 && f.defs[open[len(open)-1]].end <= at {
			end := f.defs[open[len(open)-1]].end
			open = open[:len(open)-1]
			around := -1
			if len(open) > 0 {
				around = open[len(open)-1]
			}
			f.inner = append(f.inner, boundary{end, around})
		}
	}
	for _, m := range indentDefRe.FindAllStringSubmatchIndex(f.code, -1) {
		body := lineEnd(f.code, m[1])
		if i := strings.IndexByte(f.code[m[1]:body], '('); i >= 0 {
			body = lineEnd(f.code, closing(f.code, m[1]+i))
		}
		f.defs = append(f.defs, def{start: m[0], body: body, end: f.indentEnd(body, m[3]-m[2]), name0: m[4], name1: m[5]})
		leave(m[0])
		open = append(open, len(f.defs)-1)
		f.inner = append(f.inner, boundary{m[0], len(f.defs) - 1})
	}
	leave(len(f.code))
}

// saysCSV reports whether the file says CSV between from and to.
func (f *file) saysCSV(from, to int) bool {
	i := sort.SearchInts(f.csvAt, from)
	return i < len(f.csvAt) && f.csvAt[i] < to
}

// calls returns where name is followed by its arguments.
func (f *file) calls(name string) []int {
	var out []int
	for _, at := range f.idents[name] {
		if strings.HasPrefix(strings.TrimLeft(f.code[at+len(name):], " \t\r\n"), "(") {
			out = append(out, at)
		}
	}
	return out
}

// arguments returns the offset of the parenthesis that opens a call's
// arguments.
func (f *file) arguments(at int) int { return at + strings.IndexByte(f.code[at:], '(') }

// text is a function's statements, up to the limit.
func (f *file) text(fn span) string { return f.view[fn.body:min(fn.end, fn.body+maxBody)] }

// of returns the facts of fn, or nil when the file has more functions to
// examine than the limit.
func (f *file) of(fn span, safe *neutralisers) *facts {
	if known, ok := f.facts[fn.start]; ok {
		return known
	}
	if len(f.facts) >= maxFunctions {
		return nil
	}
	whole := f.view[fn.start:min(fn.end, fn.start+maxBody)]
	known := &facts{local: localRe.MatchString(whole), neutral: f.neutral(fn, safe)}
	known.text = hasTextCell(f.text(fn), false) || f.builtElsewhere(fn)
	f.facts[fn.start] = known
	return known
}

// span is a function: its header from start, its statements from body.
type span struct {
	start, body, end int
	name             string
	top              bool // no function: a top-level statement
}

var (
	indentDefRe = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(?:self\.)?(\w+)`)
	// headerRe reads a function's name from the text before its brace.
	headerRe = regexp.MustCompile(`(\w+)\s*(?:<[^<>]*>)?\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*(?:(?:->|:)[^;{}]*|throws[\w\s.,]+|const|\([^()]*\)|[\w*.\[\]]+)?\s*$`)
	arrowRe  = regexp.MustCompile(`(\w+)\s*(?::[^=;{}]*)?=\s*(?:async\s*)?(?:<[^<>]*>\s*)?(?:\((?:[^()]|\([^()]*\))*\)|\w+)\s*(?::[^=;]*)?=>\s*$`)
	// assignedRe is R.draw = function (...) and draw: function (...).
	assignedRe = regexp.MustCompile(`(\w+)\s*[=:]\s*(?:async\s+)?function\s*\*?\s*\w*\s*\((?:[^()]|\([^()]*\))*\)\s*$`)
	blockRe    = regexp.MustCompile(`^(?:if|for|foreach|while|switch|catch|try|else|do|using|lock|with|synchronized|when|match|loop|unless|until|return|new)$`)
)

// functionAt returns the function around at. A callback handed to map or
// forEach belongs to the function that calls it; one with no named function
// around it (a route handler) is its own. Code outside any function is the
// top-level statement it stands in, or the page in PHP.
func (f *file) functionAt(at int) span {
	if indented(f.lang) {
		if i := f.innermost(at); i >= 0 {
			d := f.defs[i]
			return span{start: d.start, body: d.body, end: d.end, name: f.code[d.name0:d.name1]}
		}
		return f.topLevel(at)
	}
	if i := f.innermost(at); i >= 0 {
		if s, ok := f.functionOf(i); ok {
			return s
		}
	}
	return f.topLevel(at)
}

// functionOf returns the function that brace i stands in or opens: the nearest
// named one, or else the outermost unnamed one.
func (f *file) functionOf(i int) (span, bool) {
	var path []int
	fn, found := span{}, false
	for ; i >= 0; i = f.braces[i].parent {
		if f.braces[i].resolved {
			fn, found = f.braces[i].fn, f.braces[i].found
			break
		}
		path = append(path, i)
		if s, ok := f.header(i); ok && s.name != "" {
			fn, found = s, true
			break
		}
	}
	// Back in: a brace outside every function so far may open an unnamed one.
	for j := len(path) - 1; j >= 0; j-- {
		b := &f.braces[path[j]]
		if !found {
			fn, found = f.header(path[j])
		}
		b.resolved, b.fn, b.found = true, fn, found
	}
	return fn, found
}

// header reads the function that brace i opens from the text before it.
func (f *file) header(i int) (span, bool) {
	open := f.braces[i].open
	from := max(0, open-600)
	head := f.code[from:open]
	s := span{start: open, body: open, end: f.braces[i].end}
	if strings.HasSuffix(strings.TrimRight(head, " \t\r\n"), "=>") {
		if m := arrowRe.FindStringSubmatchIndex(head); m != nil {
			s.name, s.start = head[m[2]:m[3]], from+m[2]
		}
		return s, true
	}
	if m := assignedRe.FindStringSubmatchIndex(head); m != nil {
		s.name, s.start = head[m[2]:m[3]], from+m[2]
		return s, true
	}
	m := headerRe.FindStringSubmatchIndex(head)
	if len(m) < 4 || blockRe.MatchString(head[m[2]:m[3]]) {
		return span{}, false
	}
	s.start = from + m[2]
	if n := head[m[2]:m[3]]; n != "function" && n != "func" && n != "fn" && n != "fun" {
		s.name = n
	}
	return s, true
}

// declaration returns the function of this file with that name.
func (f *file) declaration(name string) (span, bool) {
	for _, at := range f.calls(name) {
		inside := at
		if !indented(f.lang) {
			end := closing(f.code, f.arguments(at))
			open := strings.IndexByte(f.code[end:min(len(f.code), end+maxRow)], '{')
			if open < 0 {
				continue
			}
			inside = end + open + 1
		}
		if s := f.functionAt(inside); s.name == name && s.start <= at && at < s.body {
			return s, true
		}
	}
	return span{}, false
}

// indentEnd returns where the block below from, deeper than indent, ends.
func (f *file) indentEnd(from, indent int) int {
	for pos := from; pos < len(f.code); {
		end := lineEnd(f.code, pos)
		line := f.view[pos:end]
		if t := strings.TrimLeft(line, " \t"); pos > from && strings.TrimSpace(t) != "" && len(line)-len(t) <= indent {
			return pos
		}
		pos = end + 1
	}
	return len(f.code)
}

var topNameRe = regexp.MustCompile(`^(?:export\s+)?(?:default\s+)?(?:const|let|var|val|function)\s+(\w+)`)

// topLevel is the statement around at that starts in the first column.
func (f *file) topLevel(at int) span {
	if f.lang == lexctx.LangPHP {
		return span{end: len(f.code), top: true}
	}
	s := span{end: len(f.code), top: true}
	i := sort.SearchInts(f.statements, at+1)
	if i > 0 {
		s.start = f.statements[i-1]
	}
	if i < len(f.statements) {
		s.end = f.statements[i] - 1
	}
	s.body = s.start
	if m := topNameRe.FindStringSubmatch(f.code[s.start:min(s.end, s.start+200)]); m != nil {
		s.name = m[1]
	}
	return s
}

func startsStatement(s string) bool {
	return s != "" && !strings.ContainsRune(" \t\r\n)}]", rune(s[0]))
}
