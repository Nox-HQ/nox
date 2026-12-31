package engine

import (
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// The rule of parsed_address.go for Python (#1613). A name belongs to the function that
// gives it a value, so the lines of that function are read, its header with them.

var (
	pyCalled  = regexp.MustCompile(`^\s*=\s*(?:(\w+)\.((?:\w+\.)*))?(\w+)\s*\(`)
	pyParsers = regexp.MustCompile(`^(?:urlparse|urlsplit|parse_url|URL)$`)
	// Only what one of these gives counts as a parser, under any name.
	pyLibrary   = regexp.MustCompile(`^(?:(?:six\.moves\.|future\.moves\.)?urllib(?:\.parse)?|urlparse|urllib3(?:\.util(?:\.url)?)?|httpx|yarl|requests\.compat)$`)
	pyInside    = regexp.MustCompile(`^(?:(?:parse|util|url|compat|moves|urllib)\.)*$`)
	pyModules   = regexp.MustCompile(`^(?:parse|util|url)$`)
	pyFrom      = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]*(\([^()]*\)|[^\n;]*)`)
	pyImport    = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*import[ \t]+([^\n;]+)`)
	pyImports   = regexp.MustCompile(`(?:^|[;:])\s*(?:import|from)\b[^;]*$`)
	pyImported  = regexp.MustCompile(`([\w.]+|\*)(?:\s+as\s+(\w+))?`)
	pyType      = regexp.MustCompile(`^\s*:\s*[\w.|\[\] \t]+`)
	pyOuterName = regexp.MustCompile(`\b(?:global|nonlocal)([\w, \t]+)`)
	joinedLine  = regexp.MustCompile(`\\\r?\n`)
	pyScope     = regexp.MustCompile(`^\s*(?:(?:async\s+)?def|class)\b`)
	// Lines that give names a value without a =.
	pyNaming = regexp.MustCompile(`^\s*(?:(?:async\s+)?def|class|import|from|case)\b`)
	pyNamed  = regexp.MustCompile(`\b(?:as|lambda|for)\b[^:]*$`)
	pyLoops  = regexp.MustCompile(`\bfor\b.*\bin\b[^:]*$`)
	pySet    = regexp.MustCompile(`^\s*(?::=|(?:[-+*/%&|^@]|\*\*|//|<<|>>)=)`)
	pyAlone  = regexp.MustCompile(`(?:^|[:;])\s*$`)
)

// maxPyLine is how much of a line is read in front of a name.
const maxPyLine = 2000

type pyAddresses struct {
	names literalLists // of the code, texts and comments blanked
	near  glance
	pairs bracketPairs
	lines []pyLine
	outer map[string]bool // named by global or nonlocal
	// parsers and modules are the names that a library gives, and nothing else.
	parsers, modules map[string]bool
}

// pyLine is a line with those it goes on in. scope is the line that opens the function it
// belongs to, -1 for the module, and last the last line of the one that it opens itself.
type pyLine struct {
	from, to, scope, last int
	set, colon            int // where its last = stands, and the last : before that, or -1
}

func newPyAddresses(content []byte) *pyAddresses {
	// A text over several lines belongs to the line it begins in, and so does what a \ joins.
	regions := lexctx.Classify(lexctx.LangPython, content)
	line := []byte(blanked(content, regions, true))
	for _, r := range regions {
		for i := r.Start; r.Kind == lexctx.KindString && i < r.End; i++ {
			line[i] = ' '
		}
	}
	code := joinedLine.ReplaceAllStringFunc(string(line), func(s string) string { return strings.Repeat(" ", len(s)) })
	a := &pyAddresses{names: literalLists{text: code}, near: glanceAt(code), pairs: bracketsIn(code), outer: map[string]bool{}}
	for _, m := range pyOuterName.FindAllStringSubmatch(code, -1) {
		for _, name := range identRE.FindAllString(m[1], -1) {
			a.outer[name] = true
		}
	}
	type open struct{ line, indent int }
	var scopes []open
	for from := 0; from < len(code); {
		to, set, colon := a.lineEnd(from)
		text := code[from:to]
		if strings.TrimSpace(text) != "" {
			indent := len(text) - len(strings.TrimLeft(text, " \t"))
			for len(scopes) > 0 && scopes[len(scopes)-1].indent >= indent {
				a.lines[scopes[len(scopes)-1].line].last = len(a.lines) - 1
				scopes = scopes[:len(scopes)-1]
			}
			scope := -1
			if pyScope.MatchString(text) {
				scopes = append(scopes, open{len(a.lines), indent})
			}
			if len(scopes) > 0 {
				scope = scopes[len(scopes)-1].line
			}
			a.lines = append(a.lines, pyLine{from: from, to: to, scope: scope, last: len(a.lines), set: set, colon: colon})
		}
		from = to + 1
	}
	for _, s := range scopes {
		a.lines[s.line].last = len(a.lines) - 1
	}
	if !a.pairs.broken { // else it is unclear anyway
		a.readImports(code)
	}
	return a
}

// readImports finds the names under which the file has the parsers of a library.
func (a *pyAddresses) readImports(code string) {
	a.parsers, a.modules = map[string]bool{}, map[string]bool{}
	var other []string // names that something else is given to
	for _, m := range pyFrom.FindAllStringSubmatch(code, -1) {
		known := pyLibrary.MatchString(m[1])
		for _, item := range pyImported.FindAllStringSubmatch(m[2], -1) {
			name := item[1]
			if item[2] != "" {
				name = item[2]
			}
			switch {
			case known && item[1] == "*":
				for _, all := range []string{"urlparse", "urlsplit"} {
					a.parsers[all] = true
				}
			case known && pyParsers.MatchString(item[1]):
				a.parsers[name] = true
			case known && pyModules.MatchString(item[1]):
				a.modules[name] = true
			default:
				other = append(other, name)
			}
		}
	}
	for _, m := range pyImport.FindAllStringSubmatch(code, -1) {
		for _, item := range pyImported.FindAllStringSubmatch(m[1], -1) {
			name, _, _ := strings.Cut(item[1], ".")
			if item[2] != "" {
				name = item[2]
			}
			if pyLibrary.MatchString(item[1]) {
				a.modules[name] = true
			} else if item[2] != "" || !pyLibrary.MatchString(name) {
				other = append(other, name)
			}
		}
	}
	for _, name := range other {
		delete(a.parsers, name)
		delete(a.modules, name)
	}
	for _, names := range []map[string]bool{a.parsers, a.modules} {
		for name := range names {
			if a.isGiven(name) {
				delete(names, name)
			}
		}
	}
}

// isGiven reports whether anything but an import gives the name a value: a def, a parameter,
// a loop.
func (a *pyAddresses) isGiven(name string) bool {
	for _, end := range a.names.occurrences(name) {
		at := end - len(name)
		l := &a.lines[a.lineAt(at)]
		if at-l.from <= maxPyLine && (a.near.isProperty(at) || pyImports.MatchString(a.names.text[l.from:at])) {
			continue
		}
		if set, _ := a.given(l, at, end); set {
			return true
		}
	}
	return false
}

// isParser reports a call of a parser, by itself or of its module.
func (a *pyAddresses) isParser(module, inside, name string) bool {
	if module == "" {
		return a.parsers[name]
	}
	return a.modules[module] && pyInside.MatchString(inside) && pyParsers.MatchString(name)
}

// lineEnd is where the line that begins at from ends, brackets and all, its last = and the
// last : before that.
func (a *pyAddresses) lineEnd(from int) (end, set, colon int) {
	code := a.names.text
	set, colon = -1, -1
	last := -1
	for i := from; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			if k, ok := a.pairs.opensAt(i); ok {
				i = a.pairs.all[k].end
			}
		case ':':
			last = i
		case '=':
			if i+1 < len(code) && code[i+1] == '=' {
				i++
			} else if i > 0 && strings.IndexByte("!<>:+-*/%&|^@", code[i-1]) < 0 {
				set, colon = i, last
			}
		case '\n':
			return i, set, colon
		}
	}
	return len(code), set, colon
}

func (a *pyAddresses) lineAt(at int) int {
	return sort.Search(len(a.lines), func(i int) bool { return a.lines[i].from > at }) - 1
}

func (a *pyAddresses) always(name string, pos int) bool {
	k := a.lineAt(pos)
	if a.pairs.broken || a.outer[name] || k < 0 {
		return false
	}
	scope := a.lines[k].scope
	from, to := 0, len(a.names.text)
	if scope >= 0 {
		from, to = a.lines[scope].from, a.lines[a.lines[scope].last].to
	}
	ends, parsed := a.names.occurrences(name), false
	i := sort.SearchInts(ends, from)
	for read := 0; i < len(ends) && ends[i] <= to; i, read = i+1, read+1 {
		if read > maxAddressNames {
			return false
		}
		at := ends[i] - len(name)
		l := &a.lines[a.lineAt(at)]
		if l.scope != scope || a.near.isProperty(at) {
			continue
		}
		set, address := a.given(l, at, ends[i])
		if set && !address {
			return false
		}
		parsed = parsed || address
	}
	return parsed
}

// given reports whether the name at this place is given a value, and whether that is a
// parsed address and nothing else.
func (a *pyAddresses) given(l *pyLine, at, end int) (set, address bool) {
	code := a.names.text
	head, start := code[l.from:at], min(l.to, int(a.near.next[end]))
	tail := code[start:min(l.to, start+200)]
	if len(head) > maxPyLine {
		return true, false
	}
	switch {
	case pyNaming.MatchString(head), pySet.MatchString(tail),
		pyNamed.MatchString(head) && !pyLoops.MatchString(head):
		return true, false
	case l.set < end || strings.HasPrefix(tail, ".") || strings.HasPrefix(tail, "["):
		return false, false // it stands behind the =, or a part of it is set
	case l.colon > at && !pyAlone.MatchString(head) && strings.IndexByte(code[end:l.colon], ';') < 0 || !a.isTarget(l, at):
		return false, false // if p: n = 1, or cache[p] = 1
	}
	if pyAlone.MatchString(head) {
		skip := len(pyType.FindString(tail))
		start, tail = start+skip, tail[skip:]
	}
	m := pyCalled.FindStringSubmatch(tail)
	if len(m) == 0 || !a.isParser(m[1], m[2], m[3]) || !pyAlone.MatchString(head) {
		return true, false
	}
	k, ok := a.pairs.opensAt(start + len(m[0]) - 1)
	if !ok {
		return true, false
	}
	next := int(a.near.next[a.pairs.all[k].end+1])
	return true, next >= l.to || code[next] == ';'
}

// isTarget reports whether the brackets around a name, in front of the =, are those of a
// list of names: (a, p) = v, but not cache[p] = v or f(p).a = v.
func (a *pyAddresses) isTarget(l *pyLine, at int) bool {
	for b := a.pairs.around(at); b >= 0 && a.pairs.all[b].at >= l.from; b = a.pairs.all[b].up {
		from := a.pairs.all[b].at
		first := int(a.near.last[from]) <= l.from // of its line
		if a.names.text[from] == '{' || !first && a.near.afterValue(from) {
			return false
		}
	}
	return true
}
