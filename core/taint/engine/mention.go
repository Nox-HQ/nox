package engine

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// A value may stand in a call more than once: escape(p) + p. Each mention is judged
// by itself, and one that is raw makes the value raw (#1524). A cleaning call around a
// value counts already (inlineSanitized); a method of the value that makes a number of
// it, p.toInt(), counts here (#1512).

type mentionKind int

const (
	mentionUnclear   mentionKind = iota // also in a cleaning call, whose result may be undone
	mentionRaw                          // part of the text, as it is
	mentionSafe                         // made a number
	mentionQuoted                       // in a shell quote that still clears
	mentionDamaged                      // in a shell quote whose result may be undone
	mentionOpaque                       // in another call whose effect is unknown
	mentionCondition                    // only asked about: p ? a : b
)

// toNumber are methods that make a number of a text, or fail.
// What they clear is up to the catalog.
var toNumber = wordSet("toInt toLong toShort toByte toDouble toFloat toIntOrNull toLongOrNull toShortOrNull " +
	"toByteOrNull toDoubleOrNull toFloatOrNull toInteger to_i to_f")

// keepsText are methods without an argument that leave a text, or a number, what it is.
var keepsText = wordSet("trim trimStart trimEnd strip lstrip rstrip chomp toString ToString to_s " +
	"toLowerCase toUpperCase lowercase uppercase downcase upcase lower upper")

// besideMost is how much of the code before a value is looked at.
const besideMost = 64

var (
	memberRe = regexp.MustCompile(`^\s*(?:\?\.|!!\.|&\.|\.)\s*([A-Za-z_]\w*)`)
	noArgsRe = regexp.MustCompile(`^\(\s*\d*\s*\)`) // or a radix
	// askedBefore, askedAfter: what stands beside a value that is only asked about.
	askedBefore = regexp.MustCompile(`(?:[=!]=|\b(?:if|not))\s*$`)
	askedAfter  = regexp.MustCompile(`^\s*(?:[=!]=|&&|\?(?:[^.?:]|$)|and\b)`)
	// joinedBefore, joinedAfter: what stands beside a value that is put in a text. A gap
	// between two values is text, which is blank here: $"{a} and {b}" in C#.
	joinedBefore = regexp.MustCompile(`(?:(?:^|[+,(\[{%])\s*|[\w)\]][ \t]{2,})$`)
	joinedAfter  = regexp.MustCompile(`^(?:\s*(?:$|[+,)\]}%])|[ \t]{2,}[\w(])`)
)

// clearedInCall reports whether v is clean in the arguments of the sink that matter: its
// value slots, or for SQL the first. cleaned says that a
// cleaning call in the statement is given v; without the arguments, it decides.
func (e *StructuralEngine) clearedInCall(lang string, sink *taint.Sink, info taint.SinkArgInfo, slots []int, slotted bool, v string, cleaned bool) bool {
	var args []string
	positional := info.PositionalArgs
	if len(positional) == 0 {
		positional = info.ArgTexts
	}
	switch {
	case !slotted && sink.VulnClass == taint.VulnSQLInjection:
		slots = []int{0}
		fallthrough
	case slotted:
		for _, i := range slots {
			if i < len(positional) {
				args = append(args, positional[i])
			}
		}
	default:
		args = append(args, positional...)
		for _, arg := range info.KeywordArgs { // in any order: one raw mention decides
			args = append(args, arg)
		}
	}
	return e.clearedWhereItStands(lang, args, v, sink.VulnClass, cleaned)
}

// clearedWhereItStands reports whether v can't harm in the given arguments: cleaned, or
// made safe at every mention. cleaned says that a cleaning call is given v.
func (e *StructuralEngine) clearedWhereItStands(lang string, args []string, v string, class taint.VulnClass, cleaned bool) bool {
	var seen [mentionCondition + 1]bool
	for _, code := range args {
		for _, kind := range e.mentions(lang, code, v, class) {
			seen[kind] = true
		}
		if seen[mentionRaw] {
			return false
		}
	}
	return cleaned || !seen[mentionUnclear] && !seen[mentionDamaged] &&
		(seen[mentionQuoted] || seen[mentionSafe] && !seen[mentionOpaque])
}

// bracket is an open one: what being inside it, and all those around it, means.
type bracket struct {
	kind mentionKind // what the bracket does with the value
	text bool        // it leaves a text what it is
}

// fixedHostRe: the text of an address up to its path, "https://api.example.com/v1?key=".
var fixedHostRe = regexp.MustCompile("[\"'`]https?://[A-Za-z0-9.-]+(?::\\d+)?[/?]")

// anyRaw reports whether a tainted value that nothing cleared of class before stands
// raw in what the statement assigns: q = escape(p) + p, q = escape(a) + b. In an address
// with a fixed host, a value beside a cleaned one chooses no host.
func (e *StructuralEngine) anyRaw(lang string, st *taint.Statement, tainted map[string]taintInfo, class taint.VulnClass) bool {
	if class == taint.VulnSSRF && st.FixedHost {
		return false
	}
	return slices.ContainsFunc(st.Reads, func(v string) bool {
		ti, ok := tainted[v]
		return ok && !ti.throughCall && !ti.clears(class, st.Line) && slices.Contains(e.mentions(lang, cmp.Or(st.Expr, st.Text), v, class), mentionRaw)
	})
}

// mentions judges each place v stands at in code, an argument with its literals blank.
func (e *StructuralEngine) mentions(lang, code, v string, class taint.VulnClass) []mentionKind {
	var out []mentionKind
	ends := bracketEnds(code)
	var arg quoteArgument
	if class == taint.VulnCommandInjection {
		arg = commandArgument(lang, code)
	}
	open := []bracket{{text: true}}
	asked := conditions(lang, code)
	for i := 0; i < len(code); i++ {
		switch c := code[i]; {
		case strings.IndexByte("([{", c) >= 0:
			open = append(open, e.bracket(lang, code, i, ends[i], open[len(open)-1], class, arg))
		case strings.IndexByte(")]}", c) >= 0:
			if len(open) > 1 {
				open = open[:len(open)-1]
			}
		case isIdentStart(c):
			end := i + 1
			for end < len(code) && isIdentPart(code[end]) {
				end++
			}
			if code[i:end] == v && !isMember(code[:i]) && !isLabel(lang, code[:i], code[end:]) && (len(asked) == 0 || asked[i] == 0) {
				out = append(out, e.mention(lang, code, i, end, open[len(open)-1], class))
			}
			i = end - 1
		}
	}
	return out
}

// bracketEnds returns, for each opening bracket, the place behind its closing one.
func bracketEnds(code string) map[int]int {
	ends := map[int]int{}
	var open []int
	for i := 0; i < len(code); i++ {
		switch {
		case strings.IndexByte("([{", code[i]) >= 0:
			open = append(open, i)
			ends[i] = len(code)
		case strings.IndexByte(")]}", code[i]) >= 0 && len(open) > 0:
			ends[open[len(open)-1]] = i + 1
			open = open[:len(open)-1]
		}
	}
	return ends
}

// bracket judges the bracket at at, whose end is known, inside around.
func (e *StructuralEngine) bracket(lang, code string, at, end int, around bracket, class taint.VulnClass, arg quoteArgument) bracket {
	if code[at] == '{' {
		return around // a part of a text, or a literal
	}
	_, number, text := e.members(lang, code, end, class)
	if number {
		return bracket{kind: mentionSafe}
	}
	callee, before := calleeBefore(code[:at])
	joins := joinsText(before, callee)
	if callee != "" {
		text = text && joins
	}
	around.text = around.text && text
	if code[at] == '(' && callee != "" && arg.besideView != nil &&
		(around.kind == mentionUnclear || around.kind == mentionOpaque) {
		call := callChain{callee: callee, start: len(before), end: end}
		switch {
		case calledIn(lang, code, call) == callee && e.argumentQuote(lang, callee):
			around.kind = mentionDamaged
			if slices.Contains(e.argumentSanitizers(lang, call, arg), class) {
				around.kind = mentionQuoted
			}
		case !joins:
			around.kind = mentionOpaque
		}
	}
	return around
}

// conditions are the parts of an expression that only choose between two others: between
// if and else in Python, before the ? in JavaScript. Each byte has the number of
// conditions around it.
func conditions(lang, code string) (around []int) {
	mark := func(from, to int) {
		if around == nil {
			around = make([]int, len(code)+1)
		}
		around[from]++
		around[to]--
	}
	defer func() {
		for i := 1; i < len(around); i++ {
			around[i] += around[i-1]
		}
	}()
	if lang != "python" && lang != "javascript" {
		return nil
	}
	starts := []int{-1} // per open bracket: where the condition at hand began
	if lang == "javascript" {
		starts[0] = 0
	}
	for i := 0; i < len(code); i++ {
		at := &starts[len(starts)-1]
		switch c := code[i]; {
		case strings.IndexByte("([{", c) >= 0:
			next := -1
			if lang == "javascript" {
				next = i + 1
			}
			starts = append(starts, next)
		case strings.IndexByte(")]}", c) >= 0:
			if len(starts) > 1 {
				starts = starts[:len(starts)-1]
			}
		case isIdentStart(c):
			end := i + 1
			for end < len(code) && isIdentPart(code[end]) {
				end++
			}
			switch word := code[i:end]; {
			case lang == "python" && word == "if":
				*at = end
			case lang == "python" && word == "else" && *at >= 0:
				mark(*at, i)
				*at = -1
			}
			i = end - 1
		case lang == "python" && c == ',':
			*at = -1
		case lang == "javascript" && (c == ',' || c == ':' || c == ';'):
			*at = i + 1
		case lang == "javascript" && c == '=' && !strings.HasPrefix(code[i:], "==") && (i == 0 || strings.IndexByte("=!<>", code[i-1]) < 0):
			*at = i + 1 // an assignment or an arrow
		case lang == "javascript" && c == '?':
			if i+1 < len(code) && (code[i+1] == '?' || code[i+1] == '.') {
				i++ // a ?? b, a?.b
				continue
			}
			mark(*at, i)
			*at = i + 1
		}
	}
	return around
}

// isLabel reports whether the name between before and after only names what follows it:
// f(v=quote(v)) in Python, { v: quote([v]) } in JavaScript.
func isLabel(lang, before, after string) bool {
	before, after = strings.TrimRight(before, anyBlank), strings.TrimLeft(after, anyBlank)
	switch lang {
	case "python":
		return strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "==") &&
			(strings.HasSuffix(before, "(") || strings.HasSuffix(before, ","))
	case "javascript":
		return strings.HasPrefix(after, ":") && (strings.HasSuffix(before, "{") || strings.HasSuffix(before, ","))
	}
	return false
}

// isMember reports whether the name after before belongs to another value: o.p, $o->p.
func isMember(before string) bool {
	return strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "...") || strings.HasSuffix(before, "->") ||
		strings.HasSuffix(before, "::")
}

func (e *StructuralEngine) mention(lang, code string, start, end int, in bracket, class taint.VulnClass) mentionKind {
	before := code[max(0, start-besideMost):start]
	if askedBefore.MatchString(before) || askedAfter.MatchString(code[end:]) {
		return mentionCondition
	}
	end, number, text := e.members(lang, code, end, class)
	switch {
	case number:
		return mentionSafe
	case in.kind != mentionUnclear:
		return in.kind
	case text && in.text && joinedBefore.MatchString(before) && joinedAfter.MatchString(code[end:]):
		return mentionRaw
	case !text && class == taint.VulnCommandInjection && shellQuoters[lang] != "":
		return mentionOpaque
	default:
		return mentionUnclear
	}
}

// members reads the methods and fields called on what ends at end. number: one of them
// makes a number of it, and those after leave it one. known: each leaves the text as it is.
func (e *StructuralEngine) members(lang, code string, end int, class taint.VulnClass) (next int, number, known bool) {
	known = true
	for {
		m := memberRe.FindStringSubmatchIndex(code[end:])
		if m == nil {
			return end, number, known
		}
		name := code[end+m[2] : end+m[3]]
		end += m[1]
		noArgs := noArgsRe.FindStringIndex(code[end:])
		if noArgs != nil {
			end += noArgs[1]
		} else if rest := strings.TrimLeft(code[end:], " \t"); rest != "" && strings.IndexByte("({", rest[0]) >= 0 {
			return end, false, false // given something
		}
		switch clears := e.clears(lang, name, class); {
		case toNumber[name] && clears:
			number = true
		case !keepsText[name] || clears: // toLowerCase makes a text of an object: no NoSQL
			return end, false, false
		}
	}
}

func (e *StructuralEngine) clears(lang, call string, class taint.VulnClass) bool {
	for _, c := range e.sanitizerClasses(lang, call) {
		if c == class {
			return true
		}
	}
	return false
}

// calleeBefore splits off the name of the call whose bracket opens behind code.
func calleeBefore(code string) (callee, before string) {
	code = strings.TrimRight(code, " \t")
	i := len(code)
	for i > 0 && (isIdentPart(code[i-1]) || code[i-1] == '.') {
		i--
	}
	before, callee = code[:i], code[i:]
	if name := strings.TrimLeft(callee, "."); name != callee {
		before, callee = before+".", name // a method of a text, which is blank here
	}
	return normalizeCallee(callee), before
}
