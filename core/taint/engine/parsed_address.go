package engine

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// A check of u.hostname, against a list or one host, says something about u only if u is a
// parsed address each time (#1604, #1613):
//
//	function load(u) {
//	  if (typeof u === 'string') u = new URL(u)
//	  if (!HOSTS.has(u.hostname)) return
//	  fetch(u.href)
//	}
//
// Called with { hostname: 'a.example', href: … }, that fetches any address. So the name has
// to come from a declaration whose block holds the check, and all it is given in that block
// is new URL(…) or the like: a let without a value has no hostname to ask for. The block of a
// var is its function, parameters and all. A parameter, a loop variable, a value out of an
// object, and whatever is not known here, do not count.

var (
	addressMade = regexp.MustCompile(`(?:^|[;{}\n])\s*(?:const|let|(var))\s+$`)
	addressIs   = regexp.MustCompile(`^\s*=\s*(?:new\s+URL|URL\s*\.\s*parse)\s*\(`)
	goesOn      = regexp.MustCompile(`^(?:as|in|instanceof|satisfies)\b`)
	addressType = regexp.MustCompile(`^\s*:\s*[\w.$|\[\] \t]+`)
	noValue     = regexp.MustCompile(`^(?:[;}\w]|$)`) // let u, and the next statement
	nameIsSet   = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)=(?:[^=]|$))`)
	loopsOver   = regexp.MustCompile(`^\s*(?:of|in)\b`)
	patternSet  = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|(?:of|in)\b)`)
	namesOther  = regexp.MustCompile(`\b(?:function|class)\s*\*?\s*$`)
	noFunction  = regexp.MustCompile(`\b(?:if|while|switch|catch|with|for(?:\s+await)?)\s*$`)
	lastWord    = regexp.MustCompile(`[\w$]+$`)
	patternAt   = regexp.MustCompile(`(?:[(,\[:=]|\b(?:const|let|var))\s*$`)
	arrowNext   = regexp.MustCompile(`^\s*=>`)
	isParameter = regexp.MustCompile(`^\s*(?:=>|:|\{)`)
	isCondition = regexp.MustCompile(`\b(?:if|while|switch|for(?:\s+await)?)\s*$`)
	// What gives an address another host: u.host = v, u["host"] = v, Object.assign(u, v).
	addressSet = regexp.MustCompile(`^\s*(?:\.\s*(?:host|hostname|href)\s*(?:=[^=]|[-+|&?]+=)|\[)`)
	assignedTo = regexp.MustCompile(`\b(?:Object|Reflect)\s*\.\s*(?:assign|definePropert(?:y|ies)|setPrototypeOf)\s*\(\s*$`)
	// Something that is given another host, and the name of a function in front of its parameters.
	hostMoved    = regexp.MustCompile(`\b(?:Object|Reflect)\s*\.\s*(?:assign|definePropert(?:y|ies)|setPrototypeOf)\s*\(\s*([\w$]+)|([\w$]+)\s*(?:\.\s*(?:host|hostname|href)|\[[^\[\]\n]*\])\s*(?:=[^=]|[-+|&?]+=)`)
	functionName = regexp.MustCompile(`([\w$]+)\s*(?:[=:]\s*(?:async\b\s*)?(?:function\b\s*\*?\s*)?)?$`)
	functionHead = regexp.MustCompile(`\bfunction\b\s*\*?\s*[\w$]*\s*$`)
	returnType   = regexp.MustCompile(`\)\s*(:[\w.$|\[\]<>, \t]+)$`)
	putsInto     = regexp.MustCompile(`\.\s*(?:push|unshift|splice|fill|concat|add|set)\s*$`)
	hostWritten  = regexp.MustCompile(`([\w$]*)\s*\.\s*(?:host|hostname|href)\s*(?:=(?:[^=>]|$)|[-+*/|&?]+=)|()\b(?:Object|Reflect)\s*\.\s*(?:assign|definePropert(?:y|ies)|setPrototypeOf)\s*\(|\]\s*(?:=(?:[^=>]|$)|[-+*/|&?]+=)`)
	pageOf       = regexp.MustCompile(`\b(?:window|document)\s*\.\s*$`)
	ownLocation  = regexp.MustCompile(`\b(?:const|let|var|function|class)\s+location\b`)
	isRead       = regexp.MustCompile(`^(?:\??\.[^.]|\[)`)
	isAsked      = regexp.MustCompile(`^(?:[=!]=|[<>+]|&&|\?[^.?]|(?:instanceof|in)\b)`)
	asksFor      = regexp.MustCompile(`(?:[=!]=|[<+!]|[^=]>|\b(?:typeof|instanceof|in))$`)
	declares     = regexp.MustCompile(`\b(?:const|let|var)$`)
	setsHere     = regexp.MustCompile(`^[^=!<>]=[^=]`)
	declaredAs   = regexp.MustCompile(`(?:,|\b(?:const|let|var))\s*$`)
	isChoice     = regexp.MustCompile(`\?[^.?:;{}][^;{}]*$`) // ok ? f(u) : null
	valueEnds    = regexp.MustCompile(`[\w$)\]]$`)
	wordAhead    = regexp.MustCompile(`(?:^|[^\w$.])(?:const|let|var|for|in|of|return|if|else|do|and|or|not|await|yield)$`)
	jsOwnURL     = regexp.MustCompile(`\b(?:class|function|const|let|var)\s+URL\b(?:\s*=\s*require\s*\(\s*['"]([^'"]*)['"]\s*\)\s*\.\s*URL[ \t]*(?:;|$|\r?\n\s*[\w}]))?`)
	notSet       = regexp.MustCompile(`(?:\bconst|[:|&]|\b(?:extends|typeof))\s*$`) // const URL = …, u: URL = …
	typeAhead    = regexp.MustCompile(`[(,{]$`)
	// Where URL comes from, if the file says so: import { URL } from 'node:url'.
	jsURLFrom = regexp.MustCompile(`\bimport\b[^;'"]*\bURL\b[^;'"]*\bfrom\s*['"]([^'"]*)|\{[^{}]*\bURL\b[^{}]*\}\s*=\s*require\s*\(\s*['"]([^'"]*)`)
)

// maxAddressNames is how many places of a name are read for one check.
const maxAddressNames = 200

// anyOfThem stands for a parameter whose place is not known.
const anyOfThem = -1

// maxType is how much of the type of a variable is read.
const maxType = 200

// addresses tells whether the variable that a check at pos calls name is always a parsed
// address. In doubt it is not.
type addresses interface {
	always(name string, pos int) bool
}

// addressesOf reads a file for it, each language in its own way.
func addressesOf(lang lexctx.Lang, content []byte) addresses {
	if lang == lexctx.LangPython {
		return newPyAddresses(content)
	}
	return newJSAddresses(content)
}

type jsAddresses struct {
	names  literalLists // of the code, texts blanked
	near   glance
	blocks bracketPairs
	ownURL bool             // URL may be something else here
	moved  map[string]bool  // addresses that get another host in any way
	others []bracketPair    // functions with a parameter named URL
	movers map[string][]int // functions of the file that change the host of a parameter, and of which
	writes bool             // something in the file is given another host
}

func newJSAddresses(content []byte) *jsAddresses {
	regions := lexctx.Classify(lexctx.LangJavaScript, content)
	code, text := blanked(content, regions, true), blanked(content, regions, false)
	a := &jsAddresses{names: literalLists{text: code}, near: glanceAt(code), blocks: bracketsIn(code), moved: map[string]bool{}}
	if a.blocks.broken { // else it is unclear anyway
		a.ownURL = true
		return a
	}
	for _, from := range []*regexp.Regexp{jsOwnURL, jsURLFrom} {
		for _, m := range from.FindAllStringSubmatchIndex(text, -1) {
			module := ""
			for i := 2; i < len(m); i += 2 {
				if m[i] >= 0 {
					module = text[m[i]:m[i+1]]
				}
			}
			known := module == "url" || module == "node:url" || module == "whatwg-url"
			if !known && lexctx.KindAt(regions, m[0]) == lexctx.KindCode {
				a.ownURL = true
			}
		}
	}
	a.ownURL = a.ownURL || a.isParameter("URL") || a.isSet("URL")
	a.ownURL = a.ownURL || len(a.others) > maxAddressNames
	a.movers = a.functionsThatMove()
	a.writes = a.changesHosts()
	return a
}

// hostChanged reports whether an address of that name is given another host anywhere in the
// file: under its name, which a helper may use too, or by a function it is handed to.
func (a *jsAddresses) hostChanged(name string) bool {
	for _, end := range a.names.occurrences(name) {
		at := end - len(name)
		tail := a.near.behind(end)
		if addressSet.MatchString(tail) || assignedTo.MatchString(a.near.before(at)) {
			return true
		}
		k := a.blocks.around(at)
		if k < 0 || isRead.MatchString(tail) || a.names.text[a.blocks.all[k].at] != '(' {
			continue
		}
		p := a.blocks.all[k].at
		which := a.movers[lastWord.FindString(strings.TrimRight(a.near.before(p), " "))]
		if len(which) == 0 {
			continue
		}
		n := a.position(p, at, false)
		if n == anyOfThem || slices.Contains(which, n) || slices.Contains(which, anyOfThem) {
			return true
		}
	}
	return false
}

// changesHosts reports whether the file gives anything but the page another host, whatever it
// is, or a property that is not named here.
func (a *jsAddresses) changesHosts() bool {
	code := a.names.text
	own := ownLocation.MatchString(code)
	for _, m := range hostWritten.FindAllStringSubmatchIndex(code, -1) {
		if m[2] < 0 && m[4] < 0 { // s[key] = v, but not const [a] = v
			if k := a.blocks.around(m[0]); k >= 0 && a.near.isSubscript(a.blocks.all[k].at) {
				return true
			}
		} else if m[4] >= 0 || !a.isPage(m[2], m[3], own) {
			return true
		}
	}
	return false
}

// isPage reports location, if that is no name of the file's own, window.location and
// document.location.
func (a *jsAddresses) isPage(at, end int, own bool) bool {
	if a.names.text[at:end] != "location" {
		return false
	}
	if a.near.isProperty(at) {
		return pageOf.MatchString(a.near.before(at))
	}
	return !own
}

// isStored reports whether the address itself is kept somewhere: in a variable, a list, an
// object, as the answer of a function. Reading from it, asking about it and handing it to a
// call keep nothing. In doubt it is stored.
func (a *jsAddresses) isStored(at, end int) bool {
	code := a.names.text
	for up := 0; up < 20; up++ {
		head, tail := strings.TrimRight(a.near.before(at), " "), a.near.behind(end)
		if isRead.MatchString(tail) || isAsked.MatchString(tail) || asksFor.MatchString(head) || nameIsSet.MatchString(tail) || declares.MatchString(head) {
			return false
		}
		k := a.blocks.around(at)
		if k < 0 {
			return true
		}
		p := a.blocks.all[k]
		before := a.near.before(p.at)
		switch {
		case code[p.at] == '[':
			return !a.near.isSubscript(p.at)
		case code[p.at] == '{':
			isKey := strings.HasPrefix(tail, ":") && !strings.HasSuffix(head, "?")
			return !isKey && !strings.HasSuffix(before, "$") // `${u}` is a text
		case a.keepsInside(k, at):
			return true
		case isCondition.MatchString(before):
			return false
		case a.near.afterValue(p.at):
			return putsInto.MatchString(before)
		}
		at, end = p.at, p.end+1 // (x || u)
	}
	return true
}

// keepsInside reports an = or => between the bracket k and the place: f(v = u), f(() => u).
func (a *jsAddresses) keepsInside(k, at int) bool {
	from := a.blocks.all[k].at + 1
	if at-from > 5*maxType {
		return true
	}
	for i := from; i < at; i++ {
		if a.blocks.around(i) == k && setsHere.MatchString(a.names.text[i-1:min(i+2, at)]) {
			return true
		}
	}
	return false
}

// functionsThatMove returns the functions of the file, by name, that give one of their
// parameters another host, and which.
func (a *jsAddresses) functionsThatMove() map[string][]int {
	code, names := a.names.text, map[string][]int{}
	note := func(start, body int, param string) {
		m := functionName.FindStringSubmatch(a.near.before(start))
		if len(m) == 0 {
			return
		}
		which := anyOfThem
		if body-start <= 5*maxType {
			at := findWord(code[start:body], param)
			if at < 0 {
				return
			}
			which = a.position(start, start+at, true)
		}
		if !slices.Contains(names[m[1]], which) {
			names[m[1]] = append(names[m[1]], which)
		}
	}
	for _, m := range hostMoved.FindAllStringSubmatchIndex(code, -1) {
		at := max(m[2], m[4]) // one of the two is -1
		if a.near.isProperty(at) {
			continue // settings.x.host is not that of x
		}
		param := code[at:max(m[3], m[5])]
		// (x, h) => x.host = h, or in parentheses.
		head := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(a.near.before(m[0]), " "), "("), " ")
		if strings.HasSuffix(head, "=>") {
			end := strings.LastIndex(code[:m[0]], "=>") + 2
			if start, ok := a.parametersBefore(end); ok {
				note(start, end, param)
			}
		}
		for k, up := a.blocks.around(m[0]), 0; k >= 0 && up < 20; up++ {
			body, start := a.functionAround(k)
			if body < 0 {
				break
			}
			note(start, a.blocks.all[body].at, param)
			k = a.blocks.all[body].up
		}
	}
	return names
}

// findWord returns where the word stands in the text, or -1.
func findWord(text, word string) int {
	for i := 0; ; {
		k := strings.Index(text[i:], word)
		if k < 0 {
			return -1
		}
		k += i
		i = k + len(word)
		if (i == len(text) || !isIdentByte(text[i])) && (k == 0 || !isIdentByte(text[k-1])) {
			return k
		}
	}
}

// position returns which argument or parameter stands at this place, counted from 0. What is
// far from the bracket is anyOfThem. Only parameters have types.
func (a *jsAddresses) position(open, at int, typed bool) int {
	k, ok := a.blocks.opensAt(open)
	if !ok {
		return 0 // x => …
	}
	if at-open > 5*maxType {
		return anyOfThem
	}
	n, inner := 0, 0
	for i := open + 1; i < at; i++ {
		if a.blocks.around(i) != k {
			continue
		}
		switch a.names.text[i] {
		case '<':
			inner++
		case '>':
			if a.names.text[i-1] != '=' {
				inner--
			}
		case ',':
			if inner <= 0 || !typed { // else it is Map<A, B>
				n++
			}
		}
	}
	return n
}

// isSet reports whether the file gives the name a value, other than in a const. A type in
// front of a = is none.
func (a *jsAddresses) isSet(name string) bool {
	for _, end := range a.names.occurrences(name) {
		at := end - len(name)
		if nameIsSet.MatchString(a.near.behind(end)) && !a.near.isProperty(at) && !notSet.MatchString(a.near.before(at)) {
			return true
		}
	}
	return false
}

// isParameter reports whether a function of the file has a parameter of that name. One with a
// body in braces is noted instead, since it means nothing outside of that.
func (a *jsAddresses) isParameter(name string) bool {
	for _, end := range a.names.occurrences(name) {
		at := end - len(name)
		tail := a.near.behind(end)
		if arrowNext.MatchString(tail) {
			return true
		}
		// (u: URL) and Map<string, URL> name a type.
		if tail == "" || strings.IndexByte(",)=:}", tail[0]) < 0 || !typeAhead.MatchString(strings.TrimRight(a.near.before(at), " ")) {
			continue
		}
		b, up := a.blocks.around(at), 0
		for b >= 0 && up < 20 && a.names.text[a.blocks.all[b].at] != '(' && !a.isBlock(b) {
			b, up = a.blocks.all[b].up, up+1
		}
		if b < 0 || a.names.text[a.blocks.all[b].at] != '(' {
			continue
		}
		if p := a.blocks.all[b]; isParameter.MatchString(a.near.behind(p.end+1)) && !isCondition.MatchString(a.near.before(p.at)) {
			body := int(a.near.next[p.end+1])
			if strings.HasPrefix(a.names.text[body:], "=>") {
				body = int(a.near.next[body+2])
			}
			k, ok := a.blocks.opensAt(body)
			if !ok || a.names.text[body] != '{' {
				return true
			}
			a.others = append(a.others, bracketPair{at: p.at, end: a.blocks.all[k].end})
		}
	}
	return false
}

func (a *jsAddresses) always(name string, pos int) bool {
	if a.ownURL || once(a.moved, name, a.hostChanged) {
		return false
	}
	code, ends := a.names.text, a.names.occurrences(name)
	next := sort.SearchInts(ends, pos)
	block, from, read := -2, -1, 0
	for i := next - 1; block == -2; i-- {
		read++
		if i < 0 || read > maxAddressNames {
			return false
		}
		at, end := ends[i]-len(name), ends[i]
		if a.near.isProperty(at) {
			continue
		}
		b := a.blocks.around(at)
		m := addressMade.FindStringSubmatch(a.near.before(at))
		if len(m) == 0 {
			continue
		}
		start := -1
		if b >= 0 {
			start = a.blocks.all[b].at
		}
		if m[1] != "" {
			b, start = a.functionAround(b)
		}
		if !a.blocks.holds(b, pos) || !a.isBlock(b) {
			continue
		}
		long := len(addressType.FindString(code[end:min(len(code), end+maxType)]))
		end += long
		next := a.near.behind(end)
		if long == maxType || !a.parsedAt(end) && (!noValue.MatchString(next) || loopsOver.MatchString(next)) {
			return false
		}
		block, from = b, start
	}
	// And it is given nothing else in the whole block: a function above it may do so too.
	to := len(code)
	if block >= 0 {
		to = a.blocks.all[block].end
	}
	for i := sort.SearchInts(ends, from+1); i < len(ends) && ends[i] <= to; i++ {
		read++
		if read > maxAddressNames {
			return false
		}
		if at := ends[i] - len(name); !a.near.isProperty(at) && (a.givenElse(at, ends[i]) || a.writes && a.isStored(at, ends[i])) {
			return false
		}
	}
	return true
}

// functionAround returns the body of the function that holds block k, and where its parameters
// begin: -1 and -1 is the file.
func (a *jsAddresses) functionAround(k int) (body, start int) {
	for up := 0; k >= 0 && up < maxAddressNames; k, up = a.blocks.all[k].up, up+1 {
		at := a.blocks.all[k].at
		if a.names.text[at] != '{' {
			continue
		}
		if start, ok := a.parametersBefore(at); ok {
			return k, start
		}
	}
	return -1, -1
}

// parametersBefore returns where the parameters begin if those of a function end at this
// place, with its return type and its arrow.
func (a *jsAddresses) parametersBefore(end int) (int, bool) {
	code := a.names.text
	head := code[:a.near.last[end]]
	arrow := strings.HasSuffix(head, "=>")
	if arrow {
		head = code[:a.near.last[len(head)-2]]
	}
	if m := returnType.FindStringSubmatchIndex(head[max(0, len(head)-maxType):]); len(m) > 0 {
		head = code[:a.near.last[len(head)-(m[3]-m[2])]]
	}
	if !strings.HasSuffix(head, ")") {
		word := lastWord.FindString(head[max(0, len(head)-maxType):])
		return len(head) - len(word), arrow && word != ""
	}
	open := a.blocks.all[a.blocks.around(len(head)-1)].at
	name := a.near.before(open)
	switch {
	case arrow || functionHead.MatchString(name):
		return open, true
	case end-len(head) > 2*maxType || strings.Contains(code[len(head):end], "\n"): // log(), and a block in the next line
		return 0, false
	}
	return open, lastWord.MatchString(strings.TrimRight(name, " ")) && !noFunction.MatchString(name)
}

// typedSet returns where the = of u: Type = … stands, from at to end, else -1. What is
// too long to be read counts.
func (a *jsAddresses) typedSet(at, end int) int {
	code := a.names.text
	i := int(a.near.next[end])
	if i >= len(code) || code[i] != ':' || !declaredAs.MatchString(a.near.before(at)) {
		return -1
	}
	i = int(a.near.next[i+1])
	for steps, inner := 0, 0; i < len(code); i, steps = i+1, steps+1 {
		if steps > 5*maxType {
			return i
		}
		switch code[i] {
		case '(', '[', '{':
			if k, ok := a.blocks.opensAt(i); ok {
				i = a.blocks.all[k].end
			}
		case '<':
			inner++
		case '>':
			inner--
		case '\n': // the type may go on in the next line
			last, next := code[a.near.last[i]-1], a.near.behind(i)
			if inner <= 0 && strings.IndexByte("|&", last) < 0 && (next == "" || strings.IndexByte("|&=", next[0]) < 0) {
				return -1
			}
		case ',', ';', ')', ']', '}':
			if code[i] != ',' || inner <= 0 { // else it is Map<A, B>
				return -1
			}
		case '=':
			if i+1 < len(code) && code[i+1] == '>' {
				i++
				continue
			}
			if i+1 < len(code) && code[i+1] == '=' {
				return -1
			}
			return i
		}
	}
	return -1
}

// glance is a text with what stands next to each place, however much space there is between:
// a comment is blank too. It is worked out once, since every check looks at many places.
type glance struct {
	code       string
	last, next []int32 // where the text before a place ends, and where the one behind begins
}

func glanceAt(code string) glance {
	g := glance{code: code, last: make([]int32, len(code)+1), next: make([]int32, len(code)+1)}
	for i := range len(code) {
		g.last[i+1] = g.last[i]
		if !isSpaceByte(code[i]) {
			g.last[i+1] = int32(i + 1)
		}
	}
	g.next[len(code)] = int32(len(code))
	for i := len(code) - 1; i >= 0; i-- {
		g.next[i] = g.next[i+1]
		if !isSpaceByte(code[i]) {
			g.next[i] = int32(i)
		}
	}
	return g
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// before returns the text before a place, and one space for all there is between.
func (g *glance) before(at int) string {
	last := int(g.last[at])
	if last == at {
		return g.code[max(0, last-40):last]
	}
	return g.code[max(0, last-40):last] + " "
}

func (g *glance) behind(end int) string {
	next := int(g.next[end])
	return g.code[next:min(len(g.code), next+40)]
}

// isProperty reports a name behind a dot: a.u, but not ...u.
func (g *glance) isProperty(at int) bool {
	head := strings.TrimRight(g.before(at), " ")
	return strings.HasSuffix(head, ".") && !strings.HasSuffix(head, "...")
}

// afterValue reports a bracket behind a value: list[u] or f(u), but not const [u].
func (g *glance) afterValue(at int) bool {
	head := strings.TrimRight(g.before(at), " ")
	return valueEnds.MatchString(head) && !wordAhead.MatchString(head)
}

// isSubscript reports list[u] in JavaScript. Behind a ) it may be if (more) [u] = v.
func (g *glance) isSubscript(at int) bool {
	return g.code[at] == '[' && g.afterValue(at) && g.code[g.last[at]-1] != ')'
}

// parsedAt reports whether = new URL(…) stands at end, and nothing goes on behind it.
func (a *jsAddresses) parsedAt(end int) bool {
	start := int(a.near.next[end])
	if slices.ContainsFunc(a.others, func(p bracketPair) bool { return p.at < start && start < p.end }) {
		return false
	}
	m := addressIs.FindString(a.names.text[start:min(len(a.names.text), start+200)])
	if m == "" {
		return false
	}
	k, ok := a.blocks.opensAt(start + len(m) - 1)
	if !ok {
		return false
	}
	rest := a.near.behind(a.blocks.all[k].end + 1)
	return rest == "" || rest[0] == ';' || rest[0] == '}' || isIdentByte(rest[0]) && !goesOn.MatchString(rest)
}

// givenElse reports whether the name at this place may be given something else, or is the
// name of another variable.
func (a *jsAddresses) givenElse(at, end int) bool {
	code := a.names.text
	tail := a.near.behind(end)
	if nameIsSet.MatchString(tail) && !a.parsedAt(end) || loopsOver.MatchString(tail) || arrowNext.MatchString(tail) || namesOther.MatchString(a.near.before(at)) {
		return true
	}
	if set := a.typedSet(at, end); set >= 0 && !a.parsedAt(set) {
		return true
	}
	for b, up := a.blocks.around(at), 0; b >= 0 && !a.isBlock(b); b, up = a.blocks.all[b].up, up+1 {
		p := a.blocks.all[b]
		behind := a.near.behind(p.end + 1)
		if up > 20 {
			return true
		}
		if a.near.isSubscript(p.at) {
			return false // list[u] = v
		}
		if patternSet.MatchString(behind) || code[p.at] != '(' && a.typedSet(p.at, p.end+1) >= 0 {
			return true // ({ u } = v), [u] = v, const { u }: Address = v
		}
		if code[p.at] == '(' {
			// (u) => …, function (u) { … }, catch (u) { … }
			head := a.near.before(p.at)
			return isParameter.MatchString(behind) && !strings.HasPrefix(tail, ".") && !isCondition.MatchString(head) &&
				(behind[0] != ':' || !isChoice.MatchString(head))
		}
	}
	return false
}

// bracketPairs are the brackets of a text, by where they open.
type bracketPairs struct {
	all    []bracketPair
	in     []int32 // for each place, the innermost pair that holds it, or -1
	broken bool
}

type bracketPair struct{ at, end, up int }

func bracketsIn(code string) bracketPairs {
	b := bracketPairs{in: make([]int32, len(code)+1)}
	open := -1
	for i := 0; i < len(code); i++ {
		b.in[i] = int32(open)
		switch c := code[i]; c {
		case '(', '[', '{':
			b.all = append(b.all, bracketPair{at: i, end: len(code), up: open})
			open = len(b.all) - 1
		case ')', ']', '}':
			if open < 0 || strings.IndexByte("([{", code[b.all[open].at]) != strings.IndexByte(")]}", c) {
				b.broken = true
				return b
			}
			b.all[open].end = i
			open = b.all[open].up
		}
	}
	b.in[len(code)] = int32(open)
	b.broken = open >= 0
	return b
}

// opensAt returns the pair that opens at this place.
func (b *bracketPairs) opensAt(at int) (int, bool) {
	return slices.BinarySearchFunc(b.all, at, func(p bracketPair, at int) int { return p.at - at })
}

// around returns the innermost pair that holds the place, or -1.
func (b *bracketPairs) around(at int) int { return int(b.in[at]) }

func (b *bracketPairs) holds(k, at int) bool {
	return k < 0 || b.all[k].at < at && at < b.all[k].end
}

// isBlock reports braces that hold statements, not an object or a pattern.
func (a *jsAddresses) isBlock(k int) bool {
	return k < 0 || a.names.text[a.blocks.all[k].at] == '{' && !patternAt.MatchString(a.near.before(a.blocks.all[k].at))
}
