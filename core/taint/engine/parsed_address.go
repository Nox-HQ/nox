package engine

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// A check of u.hostname says something about u only if u is a parsed address each time:
//
//	function load(u) {
//	  if (typeof u === 'string') u = new URL(u)
//	  if (!HOSTS.has(u.hostname)) return
//	  fetch(u.href)
//	}
//
// Called with { hostname: 'a.example', href: … }, that fetches any address. So the name has
// to come from a const or let whose block holds the check, and all it is given in that block
// is new URL(…): a let without a value has no hostname to ask for. A parameter, a loop
// variable, a var, a value out of an object, and whatever is not known here, do not count.

var (
	addressMade  = regexp.MustCompile(`(?:^|[;{}\n])\s*(?:const|let)\s+$`)
	addressIs    = regexp.MustCompile(`^\s*=\s*(?:new\s+URL|URL\s*\.\s*parse)\s*\(`)
	addressType  = regexp.MustCompile(`^\s*:\s*[\w.$|\[\] \t]+`)
	addressOpen  = regexp.MustCompile(`^[ \t]*(?:;|\r?\n)`) // let u
	addressRead  = regexp.MustCompile(`^\s*\??\.\s*[A-Za-z_$]`)
	addressAsked = regexp.MustCompile(`\bif\s*\(\s*!?\s*$`)
	nameIsSet    = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|(?:[-+*/%&|^]|\*\*|<<|>>>?|&&|\|\||\?\?)=(?:[^=]|$))`)
	loopsOver    = regexp.MustCompile(`^\s*(?:of|in)\b`)
	patternSet   = regexp.MustCompile(`^\s*(?:=(?:[^=>]|$)|(?:of|in)\b)`)
	patternAt    = regexp.MustCompile(`(?:[(,\[:=]|\b(?:const|let|var))\s*$`)
	arrowNext    = regexp.MustCompile(`^\s*=>`)
	isParameter  = regexp.MustCompile(`^\s*(?:=>|:|\{)`)
	isCondition  = regexp.MustCompile(`\b(?:if|while|switch)\s*$`)
	jsOwnURL     = regexp.MustCompile(`\b(?:class|function|const|let|var|as)\s+URL\b`)
)

// maxAddressNames is how many places of a name are read for one check.
const maxAddressNames = 200

// addresses reads which variables of a JavaScript file always hold a parsed address.
type addresses struct {
	names  literalLists // of the code, texts blanked
	blocks jsPairs
	ownURL bool
}

func newAddresses(content []byte) *addresses {
	code := blanked(content, lexctx.Classify(lexctx.LangJavaScript, content), true)
	return &addresses{names: literalLists{text: code}, blocks: jsPairsOf(code), ownURL: jsOwnURL.MatchString(code)}
}

// always reports whether the variable that a check at pos calls name is always one.
func (a *addresses) always(name string, pos int) bool {
	code, ends := a.names.text, a.names.occurrences(name)
	next := sort.SearchInts(ends, pos)
	block, read := -2, 0
	for i := next - 1; block == -2; i-- {
		read++
		if i < 0 || a.ownURL || a.blocks.broken || read > maxAddressNames {
			return false
		}
		at, end := ends[i]-len(name), ends[i]
		if isProperty(code, at) {
			continue
		}
		b := a.blocks.around(at)
		if addressMade.MatchString(code[max(0, at-40):at]) && a.blocks.holds(b, pos) && a.blocks.isBlock(code, b) {
			end += len(addressType.FindString(code[end:min(len(code), end+200)]))
			empty := addressOpen.MatchString(code[end:]) && !nameIsSet.MatchString(code[end:])
			if !empty && !a.parsedAt(end) {
				return false
			}
			block = b
			continue
		}
		// Anything else between the two might be a variable of the same name.
		asked := addressAsked.MatchString(code[max(0, at-40):at]) && strings.HasPrefix(strings.TrimLeft(code[end:], " \t"), ")")
		parsed := a.blocks.isBlock(code, b) && a.parsedAt(end)
		if !asked && !parsed && !addressRead.MatchString(code[end:min(len(code), end+40)]) {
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
		if at := ends[i] - len(name); !isProperty(code, at) && a.givenElse(at, ends[i]) {
			return false
		}
	}
	return true
}

// isProperty reports a name behind a dot: a.u, but not ...u.
func isProperty(code string, at int) bool {
	before := strings.TrimRight(code[max(0, at-40):at], " \t\r\n")
	return strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "...")
}

// parsedAt reports whether = new URL(…) stands at end, and nothing goes on behind it.
func (a *addresses) parsedAt(end int) bool {
	code := a.names.text
	m := addressIs.FindString(code[end:min(len(code), end+200)])
	if m == "" {
		return false
	}
	k, ok := slices.BinarySearchFunc(a.blocks.all, end+len(m)-1, func(b jsPair, at int) int { return b.at - at })
	if !ok {
		return false
	}
	rest := strings.TrimLeft(code[a.blocks.all[k].end+1:], " \t\r")
	line := strings.HasPrefix(rest, "\n")
	rest = strings.TrimLeft(rest, " \t\r\n")
	return rest == "" || rest[0] == ';' || rest[0] == '}' || line && isIdentByte(rest[0])
}

// givenElse reports whether the name at this place may be given something else, or is the
// name of another variable.
func (a *addresses) givenElse(at, end int) bool {
	code := a.names.text
	tail := code[end:min(len(code), end+40)]
	if nameIsSet.MatchString(tail) && !a.parsedAt(end) || loopsOver.MatchString(tail) || arrowNext.MatchString(tail) {
		return true
	}
	for b, up := a.blocks.around(at), 0; b >= 0 && !a.blocks.isBlock(code, b); b, up = a.blocks.all[b].up, up+1 {
		p := a.blocks.all[b]
		behind := code[p.end+1 : min(len(code), p.end+40)]
		if up > 20 || patternSet.MatchString(behind) {
			return true // ({ u } = v), [u] = v
		}
		if code[p.at] == '(' {
			// (u) => …, function (u) { … }, catch (u) { … }
			return isParameter.MatchString(behind) && !isCondition.MatchString(code[max(0, p.at-40):p.at])
		}
	}
	return false
}

// jsPairs are the brackets of a text, by where they open.
type jsPairs struct {
	all    []jsPair
	broken bool
}

type jsPair struct{ at, end, up int }

func jsPairsOf(code string) jsPairs {
	var b jsPairs
	open := -1
	for i := 0; i < len(code); i++ {
		switch c := code[i]; c {
		case '(', '[', '{':
			b.all = append(b.all, jsPair{at: i, end: len(code), up: open})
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
	b.broken = open >= 0
	return b
}

// around returns the innermost pair that holds the place, or -1.
func (b *jsPairs) around(at int) int {
	k := sort.Search(len(b.all), func(i int) bool { return b.all[i].at >= at }) - 1
	for k >= 0 && b.all[k].end < at {
		k = b.all[k].up
	}
	return k
}

func (b *jsPairs) holds(k, at int) bool {
	return k < 0 || b.all[k].at < at && at < b.all[k].end
}

// isBlock reports braces that hold statements, not an object or a pattern.
func (b *jsPairs) isBlock(code string, k int) bool {
	return k < 0 || code[b.all[k].at] == '{' && !patternAt.MatchString(code[max(0, b.all[k].at-40):b.all[k].at])
}
