package engine

import (
	"regexp"
	"strings"
)

// A command built from a list whose items are all quoted holds no text of the list outside
// quotes: ' '.join(shlex.quote(a) for a in args), list.map(v => quote([v])).join(' ').

var (
	pyJoin    = regexp.MustCompile(`\.\s*join\s*\(`)
	pyShJoin  = regexp.MustCompile(`\b([\w.]*\bjoin)\s*\(`)
	pyEach    = regexp.MustCompile(`^\s+for\s`)
	pyMap     = regexp.MustCompile(`^map\s*(\()\s*(lambda\s+\w+\s*:\s*)?`)
	jsMap     = regexp.MustCompile(`(?:\?\s*)?\.\s*map\s*\(\s*(?:\([\w$\s,]*\)|[\w$]+)\s*=>\s*`)
	jsJoin    = regexp.MustCompile(`^\s*\.\s*join\s*\(\s*\)`)
	calleeNow = regexp.MustCompile(`^([\w$.]+)\s*\(`)
)

// joinText is the fixed text between the items, in a program as it is written.
var joinText = regexp.MustCompile("(?:'[ ,]*'|\"[ ,]*\")\\s*\\.\\s*join|join\\s*\\(\\s*(?:'[ ,]*'|\"[ ,]*\"|`[ ,]*`)\\s*\\)")

// otherJoin is one with another text, such as ';', behind which an item is a command.
var otherJoin = regexp.MustCompile("['\"]\\s*\\.\\s*join|join\\s*\\(\\s*['\"`]")

// unsafeAround reports whether the arguments of a call, as they are written, may put
// quotes of the shell around a value, which end at its own: 'sh -c "' + v + '"'. It is
// so where they use two kinds of quotes, or one threefold or with a backslash. It also
// reports a text between the items that ends a command.
func unsafeAround(text string) bool {
	if text == "" {
		return true
	}
	text = joinText.ReplaceAllString(text, "")
	kinds := 0
	for _, quote := range []string{"'", `"`, "`"} {
		if strings.Contains(text, quote) {
			kinds++
		}
	}
	return otherJoin.MatchString(text) || kinds > 1 || strings.Contains(text, `\`) || strings.Contains(text, `"""`) || strings.Contains(text, "'''")
}

// withoutQuotedLists is code with each list blanked whose items are all quoted and joined
// with a fixed text, and whether there was one. One whose quotes something takes apart
// again stays: ' '.join(map(quote, args))[1:-1].
func (e *StructuralEngine) withoutQuotedLists(lang, code string) (string, bool) {
	if len(code) > besideLimit || shellQuoters[lang] == "" || !strings.Contains(code, "join") {
		return code, false
	}
	var spans [][2]int
	ends := bracketEnds(code)
	switch lang {
	case "python":
		spans = e.pythonQuotedLists(code, ends)
	case "javascript":
		spans = e.javascriptQuotedLists(code, ends)
	}
	out, found := []byte(code), false
	for _, s := range spans {
		as := callChain{callee: shellQuoters[lang], start: s[0], end: s[1]}
		if e.quoteDamaged(lang, commandArgument(lang, code), as) {
			continue
		}
		found = true
		for i := s[0]; i < s[1]; i++ {
			out[i] = ' '
		}
	}
	return string(out), found
}

func (e *StructuralEngine) pythonQuotedLists(code string, ends map[int]int) (spans [][2]int) {
	for _, m := range pyJoin.FindAllStringIndex(code, -1) {
		open, end := m[1]-1, ends[m[1]-1]
		before := strings.TrimRight(code[:m[0]], anyBlank)
		if end == 0 || before != "" && !strings.HasSuffix(before, "return") && strings.IndexByte("([{,+%=:'\"", before[len(before)-1]) < 0 {
			continue // the text between the items is no literal, whose place is blank
		}
		if e.quotesEach(code, open+1, end-1, ends) {
			spans = append(spans, [2]int{len(before), end})
		}
	}
	for _, m := range pyShJoin.FindAllStringSubmatchIndex(code, -1) {
		if name := code[m[2]:m[3]]; ends[m[1]-1] != 0 && !isMember(code[:m[0]]) && e.shellJoin(name) {
			spans = append(spans, [2]int{m[0], ends[m[1]-1]})
		}
	}
	return spans
}

// shellJoin reports whether name is shlex.join, which quotes each item itself.
func (e *StructuralEngine) shellJoin(name string) bool {
	stands := e.meant(name)
	return stands == "shlex.join" || stands == "" && name == "shlex.join" && !e.rebound["shlex"]
}

// quotesEach reports whether code[from:to], what join is given, yields quoted texts only.
func (e *StructuralEngine) quotesEach(code string, from, to int, ends map[int]int) bool {
	from, to = trimSpan(code, from, to)
	if from < to && code[from] == '[' && ends[from] == to {
		from, to = trimSpan(code, from+1, to-1)
	}
	if m := pyMap.FindStringSubmatchIndex(code[from:to]); m != nil {
		if ends[from+m[2]] != to {
			return false
		}
		item := from + m[1]
		comma := topLevel(code, item, to, ends, func(i int) bool { return code[i] == ',' })
		if m[4] >= 0 { // map(lambda a: quote(a), args)
			return e.quotedItem("python", code, item, comma, ends)
		}
		return comma < to && e.argumentQuote("python", strings.TrimSpace(code[item:comma]))
	}
	each := topLevel(code, from, to, ends, func(i int) bool { return pyEach.MatchString(code[i:to]) })
	return each < to && e.quotedItem("python", code, from, each, ends)
}

// topLevel is the first place in code[from:to] outside its brackets that at accepts, or to.
func topLevel(code string, from, to int, ends map[int]int, at func(int) bool) int {
	for i := from; i < to; i++ {
		if at(i) {
			return i
		}
		if end := ends[i]; end > i {
			i = end - 1
		}
	}
	return to
}

// quotedItem reports whether code[from:to] is a quoted text, alone or beside fixed ones:
// quote(a), '--x=' + quote(a), f'{quote(a)}'.
func (e *StructuralEngine) quotedItem(lang, code string, from, to int, ends map[int]int) (found bool) {
	for i := from; i < to; i++ {
		switch c := code[i]; {
		case strings.IndexByte(anyBlank+"+{}$", c) >= 0:
		case isIdentStart(c):
			m := calleeNow.FindStringSubmatchIndex(code[i:to])
			if len(m) == 0 || !e.argumentQuote(lang, code[i+m[2]:i+m[3]]) {
				return false
			}
			end := ends[i+m[1]-1]
			if end == 0 || end > to {
				return false
			}
			i, found = end-1, true
		default:
			return false // also quote(a)[1:], quote(a).strip("'")
		}
	}
	return found
}

func (e *StructuralEngine) javascriptQuotedLists(code string, ends map[int]int) (spans [][2]int) {
	starts := make(map[int]int, len(ends))
	for open, end := range ends {
		starts[end-1] = open
	}
	for _, m := range jsMap.FindAllStringIndex(code, -1) {
		open := m[0] + strings.IndexByte(code[m[0]:m[1]], '(')
		if ends[open] == 0 || !e.quotedItem("javascript", code, m[1], ends[open]-1, ends) {
			continue
		}
		join := jsJoin.FindStringIndex(code[ends[open]:])
		if join == nil {
			continue
		}
		start := m[0]
		for start > 0 {
			if c := code[start-1]; c == ')' || c == ']' {
				at, ok := starts[start-1]
				if !ok {
					break
				}
				start = at
			} else if isIdentPart(c) || c == '.' || c == '?' && code[start] == '.' {
				start--
			} else {
				break
			}
		}
		spans = append(spans, [2]int{start, ends[open] + join[1]})
	}
	return spans
}

func trimSpan(code string, from, to int) (start, end int) {
	for from < to && strings.IndexByte(anyBlank, code[from]) >= 0 {
		from++
	}
	for to > from && strings.IndexByte(anyBlank, code[to-1]) >= 0 {
		to--
	}
	return from, to
}
