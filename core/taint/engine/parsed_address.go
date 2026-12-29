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
// to come from a const or let whose block holds the check, and all it is given in that block
// is new URL(…) or the like: a let without a value has no hostname to ask for. A parameter, a loop
// variable, a var, a value out of an object, and whatever is not known here, do not count.

var (
	addressMade  = regexp.MustCompile(`(?:^|[;{}\n])\s*(?:const|let)\s+$`)
	addressIs    = regexp.MustCompile(`^\s*=\s*(?:new\s+URL|URL\s*\.\s*parse)\s*\(`)
	goesOn       = regexp.MustCompile(`^(?:as|in|instanceof|satisfies)\b`)
	addressType  = regexp.MustCompile(`^\s*:\s*[\w.$|\[\] \t]+`)
	noValue      = regexp.MustCompile(`^(?:[;}\w]|$)`) // let u, and the next statement
	addressRead  = regexp.MustCompile(`^\s*\??\.\s*[A-Za-z_$]`)
	addressAsked = regexp.MustCompile(`\bif\s*\(\s*$`)
	questionEnd  = regexp.MustCompile(`^(?:\)|(?:&&|\|\|)[^=])`)
	nameIsSet    = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)=(?:[^=]|$))`)
	loopsOver    = regexp.MustCompile(`^\s*(?:of|in)\b`)
	patternSet   = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|(?:of|in)\b)`)
	patternAt    = regexp.MustCompile(`(?:[(,\[:=]|\b(?:const|let|var))\s*$`)
	arrowNext    = regexp.MustCompile(`^\s*=>`)
	isParameter  = regexp.MustCompile(`^\s*(?:=>|:|\{)`)
	isCondition  = regexp.MustCompile(`\b(?:if|while|switch|for(?:\s+await)?)\s*$`)
	// What gives an address another host: u.host = v, u["host"] = v, Object.assign(u, v).
	addressSet = regexp.MustCompile(`^\s*(?:\.\s*(?:host|hostname|href)\s*(?:=[^=]|[-+|&?]+=)|\[)`)
	assignedTo = regexp.MustCompile(`\bObject\s*\.\s*assign\s*\(\s*$`)
	isChoice   = regexp.MustCompile(`\?[^.?:;{}][^;{}]*$`) // ok ? f(u) : null
	valueEnds  = regexp.MustCompile(`[\w$)\]]$`)
	wordAhead  = regexp.MustCompile(`(?:^|[^\w$.])(?:const|let|var|for|in|of|return|if|else|do|and|or|not|await|yield)$`)
	jsOwnURL   = regexp.MustCompile(`\b(?:class|function|const|let|var)\s+URL\b(?:\s*=\s*require\s*\(\s*['"]([^'"]*)['"]\s*\)\s*\.\s*URL[ \t]*(?:;|$|\r?\n\s*[\w}]))?`)
	notSet     = regexp.MustCompile(`(?:\bconst|[:|&]|\b(?:extends|typeof))\s*$`) // const URL = …, u: URL = …
	typeAhead  = regexp.MustCompile(`[(,{]$`)
	// Where URL comes from, if the file says so: import { URL } from 'node:url'.
	jsURLFrom = regexp.MustCompile(`\bimport\b[^;'"]*\bURL\b[^;'"]*\bfrom\s*['"]([^'"]*)|\{[^{}]*\bURL\b[^{}]*\}\s*=\s*require\s*\(\s*['"]([^'"]*)`)
)

// maxAddressNames is how many places of a name are read for one check.
const maxAddressNames = 200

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
	ownURL bool            // URL may be something else here
	moved  map[string]bool // names that are given another host
}

func newJSAddresses(content []byte) *jsAddresses {
	regions := lexctx.Classify(lexctx.LangJavaScript, content)
	code, text := blanked(content, regions, true), blanked(content, regions, false)
	a := &jsAddresses{names: literalLists{text: code}, near: glanceAt(code), blocks: bracketsIn(code), moved: map[string]bool{}}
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
	a.ownURL = a.ownURL || a.blocks.broken || a.isParameter("URL") || a.isSet("URL")
	return a
}

// hostChanged reports whether any place of the file gives an address of that name another
// host: a helper that does may call it the same.
func (a *jsAddresses) hostChanged(name string) bool {
	for _, end := range a.names.occurrences(name) {
		if addressSet.MatchString(a.near.behind(end)) || assignedTo.MatchString(a.near.before(end-len(name))) {
			return true
		}
	}
	return false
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

// isParameter reports whether a function of the file has a parameter of that name.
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
			return true
		}
	}
	return false
}

func (a *jsAddresses) always(name string, pos int) bool {
	if once(a.moved, name, a.hostChanged) {
		return false
	}
	code, ends := a.names.text, a.names.occurrences(name)
	next := sort.SearchInts(ends, pos)
	block, read := -2, 0
	for i := next - 1; block == -2; i-- {
		read++
		if i < 0 || a.ownURL || a.blocks.broken || read > maxAddressNames {
			return false
		}
		at, end := ends[i]-len(name), ends[i]
		if a.near.isProperty(at) {
			continue
		}
		b := a.blocks.around(at)
		if addressMade.MatchString(a.near.before(at)) && a.blocks.holds(b, pos) && a.isBlock(b) {
			long := len(addressType.FindString(code[end:min(len(code), end+maxType)]))
			end += long
			next := a.near.behind(end)
			if long == maxType || !a.parsedAt(end) && (!noValue.MatchString(next) || loopsOver.MatchString(next)) {
				return false
			}
			block = b
			continue
		}
		// Anything else between the two might be a variable of the same name.
		head := strings.TrimRight(a.near.before(at), " ")
		asked := strings.HasSuffix(head, "!") || addressAsked.MatchString(head) && questionEnd.MatchString(a.near.behind(end))
		parsed := a.isBlock(b) && a.parsedAt(end)
		if !asked && !parsed && !addressRead.MatchString(a.near.behind(end)) {
			return false
		}
	}
	// And it is given nothing else in the whole block: a function above it may do so too.
	from, to := -1, len(code)
	if block >= 0 {
		from, to = a.blocks.all[block].at, a.blocks.all[block].end
	}
	for i := sort.SearchInts(ends, from+1); i < len(ends) && ends[i] <= to; i++ {
		read++
		if read > maxAddressNames {
			return false
		}
		if at := ends[i] - len(name); !a.near.isProperty(at) && a.givenElse(at, ends[i]) {
			return false
		}
	}
	return true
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
	if nameIsSet.MatchString(tail) && !a.parsedAt(end) || loopsOver.MatchString(tail) || arrowNext.MatchString(tail) {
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
		if patternSet.MatchString(behind) {
			return true // ({ u } = v), [u] = v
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
