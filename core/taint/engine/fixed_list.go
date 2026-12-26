package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A check against a fixed list, written as a guard:
//
//	if kind not in {"photo", "invoice"}:
//	    raise ValueError("bad")
//	open("uploads/" + kind, "wb")
//
// After it kind is one of the program's own literals and carries nothing of the
// request into any sink, like the allowlist select (allowlist_select.go). Three
// things make it a defence, and each is read, never assumed:
//
//   - the value itself is compared: not a part of it, not a changed copy;
//   - the list holds literals only, inline or bound once in the file and never
//     added to (literalList); and
//   - the branch leaves, or gives the value a literal (leavingIfs, which also says
//     how far the check counts).

// fixedListCheck is one such check. list is the name of the list, or "".
type fixedListCheck struct {
	taint.FixedValue
	list string
}

func fixedListChecks(lang lexctx.Lang, content []byte) []fixedListCheck {
	var out []fixedListCheck
	lists := literalLists{lang: lang, known: map[string]bool{}, found: map[string]string{}, enums: map[string]bool{}}
	for _, g := range leavingIfs(lang, content) {
		if lists.text == "" {
			lists.text = blanked(content, lexctx.Classify(lang, content), false)
		}
		v, list, ok := lists.leftWith(&g)
		if ok && (g.literalFor == "" || g.literalFor == v) {
			v = strings.TrimPrefix(v, "$") // as the PHP extractor names it
			out = append(out, fixedListCheck{taint.FixedValue{Line: g.line, Until: g.until, Var: v}, list})
		}
	}
	return out
}

const (
	fixVar  = `&?(\$?[A-Za-z_]\w*)(?:\.as_str\(\))?`
	fixList = `(.+?)`
)

// What a guard rules out: the value is not in the list. Each captures the list and
// the value, in the order the second field gives.
var notInList = []struct {
	re        *regexp.Regexp
	list, val int
}{
	{regexp.MustCompile(`^!\s*\(?\s*` + fixList + `\s*\.\s*(?:has|includes|contains|Contains|containsKey|ContainsKey|include\?)\s*\(\s*` + fixVar + `\s*\)\s*\)?$`), 1, 2},
	{regexp.MustCompile(`^` + fixList + `\s*\.\s*exclude\?\s*\(\s*` + fixVar + `\s*\)$`), 1, 2},
	{regexp.MustCompile(`^` + fixList + `\s*\.\s*(?:indexOf|IndexOf)\s*\(\s*` + fixVar + `\s*\)\s*(?:===?\s*-1|<\s*0)$`), 1, 2},
	{regexp.MustCompile(`^!\s*slices\.Contains\s*\(\s*` + fixList + `\s*,\s*` + fixVar + `\s*\)$`), 1, 2},
	{regexp.MustCompile(`^` + fixVar + `\s+(?:not\s+in|!in)\s+` + fixList + `$`), 2, 1},
	{regexp.MustCompile(`^not\s+` + fixVar + `\s+in\s+` + fixList + `$`), 2, 1},
}

var (
	phpNotInList = regexp.MustCompile(`^!\s*in_array\s*\(\s*` + fixVar + `\s*,\s*(.+?)\s*(,\s*true\s*)?\)$`)
	goNotInMap   = regexp.MustCompile(`^!\s*([A-Za-z_]\w*)\[([A-Za-z_]\w*)\]$`)

	notLiteral = []*regexp.Regexp{
		regexp.MustCompile(`^` + fixVar + `\s*!==?\s*` + selLit + `$`),
		regexp.MustCompile(`^!\s*` + fixVar + `\s*\.\s*(?:equals|Equals)\s*\(\s*` + selLit + `\s*\)$`),
	}
	notLiteralTurned = []*regexp.Regexp{
		regexp.MustCompile(`^` + selLit + `\s*!==?\s*` + fixVar + `$`),
		regexp.MustCompile(`^!\s*` + selLit + `\s*\.\s*(?:equals|Equals)\s*\(\s*` + fixVar + `\s*\)$`),
	}
	isGiven = regexp.MustCompile(`^` + fixVar + `(?:\s*(?:is\s+not|!==?)\s*(?:None|null|nil|undefined|""|''))?$`)
	number  = regexp.MustCompile(`^["'\x60]?\s*[-+.]?\d`)
)

// literalLists decides which lists of a file hold literals only.
type literalLists struct {
	lang  lexctx.Lang
	text  string // the file, comments blanked
	known map[string]bool
	found map[string]string
	enums map[string]bool
	// at holds the offset past each occurrence of every name in text, so that one
	// lookup reads what stands there and not the file.
	at   map[string][]int
	read int // bytes looked at so far, for the test of the cost
}

// longestList is how much of a list is read; one that is longer is not known.
const longestList = 16 << 10

// occurrences returns the offsets past each occurrence of name in the file.
func (l *literalLists) occurrences(name string) []int {
	if l.at == nil {
		l.at = map[string][]int{}
		for i := 0; i < len(l.text); {
			from := i
			for i < len(l.text) && (isIdentByte(l.text[i]) || l.text[i] == '$') {
				i++
			}
			if i == from {
				i++
				continue
			}
			l.at[l.text[from:i]] = append(l.at[l.text[from:i]], i)
		}
		l.read += len(l.text)
	}
	return l.at[name]
}

// leftWith returns the variable that is one of a list's literals wherever g's
// condition is false. One alternative that says so is enough; it may ask first
// whether the value was given at all.
func (l *literalLists) leftWith(g *leavingIf) (v, list string, ok bool) {
	cond := trimParens(strings.Join(strings.Fields(g.cond), " "))
	for _, alt := range splitTop(cond, g.or) {
		terms := splitTop(trimParens(alt), g.and)
		if v, ok := l.comparedWithLiterals(terms); ok {
			return v, "", true
		}
		given := ""
		for i, t := range terms {
			t = trimParens(t)
			if v, list, ok = l.notInList(t); ok {
				if i == len(terms)-1 && (given == "" || given == v) {
					return v, list, true
				}
				break
			}
			m := isGiven.FindStringSubmatch(t)
			other := given != "" && m != nil && given != m[1]
			if m == nil || other {
				break
			}
			given = m[1]
		}
	}
	return "", "", false
}

func (l *literalLists) comparedWithLiterals(terms []string) (string, bool) {
	v := ""
	for _, t := range terms {
		t = trimParens(t)
		got, lit := "", ""
		for _, re := range notLiteral {
			if m := re.FindStringSubmatch(t); m != nil {
				got, lit = m[1], m[2]
			}
		}
		for _, re := range notLiteralTurned {
			if m := re.FindStringSubmatch(t); m != nil {
				got, lit = m[2], m[1]
			}
		}
		if got == "" || v != "" && got != v || !l.plain(lit) || l.lang == lexctx.LangPHP && number.MatchString(lit) {
			return "", false
		}
		v = got
	}
	return v, v != ""
}

func (l *literalLists) notInList(t string) (v, list string, ok bool) {
	switch l.lang {
	case lexctx.LangPHP:
		m := phpNotInList.FindStringSubmatch(t)
		if m == nil {
			return "", "", false
		}
		body, name, ok := l.body(m[2])
		// Without `true` the comparison is loose: "1x" can equal a number.
		if ok && m[3] == "" {
			for _, lit := range litTok.FindAllString(body, -1) {
				ok = ok && !number.MatchString(lit)
			}
		}
		return m[1], name, ok
	case lexctx.LangGo:
		if m := goNotInMap.FindStringSubmatch(t); m != nil {
			_, name, ok := l.body(m[1])
			return m[2], name, ok
		}
	}
	for _, f := range notInList {
		if m := f.re.FindStringSubmatch(t); m != nil {
			if _, name, ok := l.body(m[f.list]); ok {
				return m[f.val], name, true
			}
		}
	}
	return "", "", false
}

var (
	// What builds a list from the literals in the bracket that follows.
	listOpener = `(?:new\s*(?:Set|HashSet|List|SortedSet|FrozenSet|ArrayList)?\s*(?:<[^>\n]*>)?\s*(?:string|String)?\s*(?:\[\s*\])?\s*(?:\(\s*\)\s*)?\(?\s*|` +
		`(?:frozenset|set|tuple|list|Object\.freeze)\s*\(\s*|` +
		`(?:Set|List|ImmutableSet|ImmutableList)\.of\s*|Arrays\.asList\s*|` +
		`(?:mutable|hash|linkedHash|sorted)?(?:[sS]etOf|[lL]istOf|[aA]rrayOf)\s*|` +
		`\[\s*\w*\s*\]\w+\s*|map\[string\]bool\s*|array\s*|(?:Set|List|Seq|Array)\s*|&\s*)?`
	inlineList = regexp.MustCompile(`^` + listOpener + `([\[{(])`)
	boundList  = regexp.MustCompile(`^\s*(?::\s*[^=\n;]+?)?\s*:?=\s*` + listOpener + `([\[{(])`)
	wordList   = regexp.MustCompile(`^%w[\[({]([\w\s./-]*)[\])}](?:\.freeze)?$`)
	boundWords = regexp.MustCompile(`^\s*=\s*(%w[\[({][\w\s./-]*[\])}])`)
	afterList  = regexp.MustCompile(`^\s*\)?(?:\.freeze|\s+as\s+const)?\s*$`)
	listName   = regexp.MustCompile(`^(?:(?:self|this|static)(?:\.|::))?(\$?[A-Za-z_]\w*)$`)
	valuesOf   = regexp.MustCompile(`^[\[({]\s*(\w+)\.value\s+for\s+(\w+)\s+in\s+([A-Za-z_]\w*)\s*[\])}]$`)
	boundEnum  = regexp.MustCompile(`^\s*=\s*([\[({]\s*\w+\.value\s+for\s+\w+\s+in\s+\w+\s*[\])}])`)
	goTrue     = regexp.MustCompile(`:\s*true\b`)
)

// body returns the literals of a list written inline or named.
func (l *literalLists) body(list string) (body, name string, ok bool) {
	list = strings.TrimSpace(list)
	if m := listName.FindStringSubmatch(list); m != nil {
		if seen, ok := l.known[m[1]]; ok {
			return l.found[m[1]], m[1], seen
		}
		body, ok = l.named(m[1])
		l.known[m[1]], l.found[m[1]] = ok, body
		return body, m[1], ok
	}
	if m := wordList.FindStringSubmatch(list); m != nil {
		return m[1], "", true
	}
	if m := valuesOf.FindStringSubmatch(list); m != nil {
		if _, seen := l.enums[m[3]]; !seen {
			l.enums[m[3]] = l.literalEnum(m[3])
		}
		return "", "", m[1] == m[2] && l.enums[m[3]]
	}
	m := inlineList.FindStringSubmatchIndex(list)
	if m == nil {
		return "", "", false
	}
	body, end, ok := l.literals(list, m[2])
	return body, "", ok && afterList.MatchString(list[end:])
}

// literals returns what stands in the bracket at open if it is literals only.
func (l *literalLists) literals(s string, open int) (body string, end int, ok bool) {
	s = s[:min(len(s), open+longestList)]
	end = closeAt(s, open)
	if end < 0 {
		l.read += len(s) - open
		return "", 0, false
	}
	l.read += end - open
	body = s[open+1 : end-1]
	if l.lang == lexctx.LangGo {
		body = goTrue.ReplaceAllString(body, "")
	}
	// Python: ("photo") is a text, and `in` looks for a part of it.
	if l.lang == lexctx.LangPython && s[open] == '(' && open == 0 && !strings.Contains(litTok.ReplaceAllString(body, ""), ",") {
		return "", 0, false
	}
	return body, end, literalBody(body) && l.plain(body)
}

// plain reports whether the literals in s have no places for values.
func (l *literalLists) plain(s string) bool {
	switch l.lang {
	case lexctx.LangKotlin, lexctx.LangPHP, lexctx.LangGroovy, lexctx.LangDart:
		return !strings.Contains(s, "$")
	case lexctx.LangRuby:
		return !strings.Contains(s, "#{")
	}
	return true
}

// named returns the literals of a list bound exactly once in the file and never
// set or added to elsewhere.
func (l *literalLists) named(name string) (body string, ok bool) {
	bound := 0
	for _, at := range l.occurrences(name) {
		window := l.text[at:min(len(l.text), at+occurrenceIn)]
		l.read += len(window)
		// A member of something else (`self.KINDS`, `A::KINDS`) can be set or added
		// to as well, but does not bind the name.
		before := at - len(name) - 1
		member := before >= 0 && (l.text[before] == '.' || l.text[before] == ':')
		if listChanged.MatchString(window) || afterStore.MatchString(window) || member && memberChanged.MatchString(window) {
			return "", false
		}
		if m := boundWords.FindStringSubmatch(window); m != nil {
			bound++
			body, _, ok = l.body(m[1])
		} else if m := boundEnum.FindStringSubmatch(window); m != nil {
			bound++
			body, _, ok = l.body(m[1])
		} else if m := boundList.FindStringSubmatchIndex(window); m != nil {
			bound++
			from := at + m[2]
			if window[m[2]] == '(' && strings.HasSuffix(strings.TrimSpace(window[:m[2]]), "=") {
				body, _, ok = l.literals(l.text[from:], 0)
			} else {
				body, _, ok = l.literals(l.text, from)
			}
		} else if afterRebind.MatchString(window) || strings.HasPrefix(strings.TrimLeft(window, " \t"), ":=") {
			return "", false
		}
	}
	return body, ok && bound == 1
}

var (
	listChanged   = regexp.MustCompile(`^\s*(?:<<|[|+&-]=|\.\s*(?:Add|AddRange|UnionWith|Insert|concat|replace)\s*\(|\[[^\]\n]*\]\s*=[^=])`)
	memberChanged = regexp.MustCompile(`^\s*(?:=[^=>]|\.\s*\w*(?:add|Add|push|append|put|insert)\w*\s*\()`)
	enumHead      = regexp.MustCompile(`^\s*\((?:str\s*,\s*|int\s*,\s*)?(?:enum\.)?(?:Str|Int)?Enum\)\s*:[ \t]*\n`)
)

var enumMember = regexp.MustCompile(`^[A-Za-z_]\w*\s*=\s*(?:'[^'\\\n]*'|"[^"\\\n]*"|\d+)\s*,?$`)

// literalEnum reports whether name is an enum of this Python file whose members are
// all literals.
func (l *literalLists) literalEnum(name string) bool {
	body, classes := "", 0
	for _, at := range l.occurrences(name) {
		if !strings.HasSuffix(l.text[:at-len(name)], "\nclass ") && l.text[:at-len(name)] != "class " {
			continue
		}
		classes++
		if m := enumHead.FindStringIndex(l.text[at:min(len(l.text), at+occurrenceIn)]); m != nil {
			body = l.text[at+m[1] : min(len(l.text), at+m[1]+longestList)]
		}
	}
	if classes != 1 {
		return false
	}
	l.read += len(body)
	members, indent := 0, -1
	for _, line := range strings.Split(body, "\n") {
		code := strings.TrimSpace(line)
		if code == "" {
			continue
		}
		in := len(line) - len(strings.TrimLeft(line, " \t"))
		if in == 0 {
			break
		}
		if indent < 0 {
			indent = in
		}
		switch {
		case in > indent || strings.HasPrefix(code, "def ") || strings.HasPrefix(code, "@"):
		case enumMember.MatchString(code):
			members++
		default:
			return false
		}
	}
	return members > 0
}

// attachFixedLists records each check on the units with statements it covers. A
// parameter named like the list is not the list, and one named like the value, of a
// function that starts after the check, is not the value.
func attachFixedLists(units []taint.Unit, checks []fixedListCheck) {
	if len(checks) == 0 {
		return
	}
	for ui := range units {
		u := &units[ui]
		if len(u.Stmts) == 0 {
			continue
		}
		first, last := u.Stmts[0].Line, u.Stmts[0].Line
		for i := range u.Stmts {
			first, last = min(first, u.Stmts[i].Line), max(last, u.Stmts[i].Line)
		}
		for _, c := range checks {
			if c.Line >= last || c.Until < first || hasParam(u, c.list) || u.Line > c.Line && hasParam(u, c.Var) {
				continue
			}
			u.FixedValues = append(u.FixedValues, c.FixedValue)
		}
	}
}

func hasParam(u *taint.Unit, name string) bool {
	for _, p := range u.Params {
		if name != "" && p == name {
			return true
		}
	}
	return false
}

// fixedNow is where the pass stands with one check of unit.FixedValues.
type fixedNow struct {
	begun, ended bool
	was          taintInfo // the value's taint before the check
	tainted      bool
}

// applyFixedValues takes the taint off a checked value for the statements the check
// covers, and puts it back after them.
func applyFixedValues(unit *taint.Unit, now []fixedNow, line int, tainted map[string]taintInfo) {
	for i := range now {
		c, n := &unit.FixedValues[i], &now[i]
		if !n.begun && line > c.Line && line <= c.Until {
			n.begun = true
			if n.was, n.tainted = tainted[c.Var]; n.tainted {
				delete(tainted, c.Var)
			}
		}
		if n.tainted && !n.ended && line > c.Until {
			n.ended = true
			if _, again := tainted[c.Var]; !again {
				tainted[c.Var] = n.was
			}
		}
	}
}
