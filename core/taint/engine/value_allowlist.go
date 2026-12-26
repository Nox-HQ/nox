package engine

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// A fixed-list guard is a membership check whose other branch leaves:
//
//	kind = request.args.get("kind")
//	if kind not in {"photo", "invoice"}:
//	    raise ValueError("bad")
//	open("uploads/" + kind, "wb")
//
// The value is now one of the two the code wrote down, so it carries nothing
// the request supplied any further, and no sanitizer was called to say so.
// TAINT-004 reported it exactly as it reported the unguarded one
// (Nox-HQ/nox#1454). What makes the check a guard is three things together:
//
//  1. it compares the VALUE ITSELF, not a part of it (`kind[0]`, `kind.strip()`
//     and `str(kind)` say nothing about `kind`);
//  2. it compares it against a list that is provably the code's own literals:
//     written inline, a name bound once to literals only that is never rebound
//     or added to, or the values of an enum defined in the file whose members
//     are literals. A list a request can reach is no check, and neither is one
//     this cannot read;
//  3. the branch that means "not in the list" leaves (`raise`, `return`,
//     `sys.exit`, `abort`, …), so nothing after the check runs on a value that
//     failed it.
//
// The guard clears every class: the value is one of the code's own literals,
// so no sink can be reached by anything the client chose.

// valueAllowlistsFor returns the fixed-list guards in content.
func valueAllowlistsFor(lang lexctx.Lang, content []byte) []taint.ValueAllowlist {
	switch lang {
	case lexctx.LangPython:
		return pyValueAllowlists(content)
	}
	return nil
}

var (
	// pyLeavesRe is a statement that leaves the handler or the function: the
	// check is only a guard when the failing branch cannot fall through.
	pyLeavesRe = regexp.MustCompile(`^(?:[\w$]+\.)*(?:return|raise|abort|exit|_exit|panic)\b`)
	// pyBareIdent is the value itself: a single name, no subscript, call,
	// attribute or operator.
	pyBareIdent = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	// pyEnumComp is a comprehension over the enum's members, `{k.value for k in
	// Kind}` (a list or tuple of the same shape counts too). The loop variable
	// must be the same name on both sides; RE2 has no backreference, so the
	// match is checked in code.
	pyEnumComp = regexp.MustCompile(`^[\(\[\{]\s*([A-Za-z_]\w*)\.value\s+for\s+([A-Za-z_]\w*)\s+in\s+([A-Za-z_]\w*)(?:\s+if\s+[^\)\]\}]+)?\s*[\)\]\}]$`)
	// pyCallWrap unwraps a call that only builds a collection of its argument.
	pyCallWrap = regexp.MustCompile(`^(?:frozenset|set|tuple|list)\s*\(\s*(.+?)\s*\)$`)
	// pyEnumClass finds an enum's declaration in the file.
	pyEnumClass = `(?m)^class\s+%s\s*\(([^)\n]*)\)\s*:`
	pyEnumBase  = regexp.MustCompile(`\b(?:Enum|IntEnum|StrEnum|Flag|IntFlag)\b`)
	// pyEnumMember is one literal member of an enum.
	pyEnumMember = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?::\s*[^=\n]+)?=\s*(.+?)\s*(?:#.*)?$`)
	// pyDefParams is a function header, for spotting a parameter that shadows a
	// module-level name the guard would otherwise trust.
	pyDefParams = regexp.MustCompile(`(?m)\bdef\s+[A-Za-z_]\w*\s*\(([^)\n]*)\)`)
)

// pyValueAllowlists finds the Python fixed-list guards, per 1-based line of the
// last statement of the branch that leaves.
func pyValueAllowlists(content []byte) []taint.ValueAllowlist {
	text := string(content)
	lines := strings.Split(text, "\n")
	literal := map[string]bool{}
	known := func(coll string) bool {
		if ok, seen := literal[coll]; seen {
			return ok
		}
		ok := pyFixedCollection(text, coll)
		literal[coll] = ok
		return ok
	}
	var out []taint.ValueAllowlist
	for i, line := range lines {
		_, cond, rest, ok := pyIfHeader(line)
		if !ok {
			continue
		}
		v, coll, allowsWhenTrue, ok := pyMemberTest(cond)
		if !ok || !known(coll) {
			continue
		}
		last, leaves := pyBranchLeaves(lines, i, pyIndent(line), rest)
		if allowsWhenTrue {
			// `if v in C:` guards only when its else branch leaves.
			at := pyElseAt(lines, max(last, i)+1, pyIndent(line))
			if at < 0 {
				continue
			}
			last, leaves = pyBranchLeaves(lines, at, pyIndent(line), pyElseRest(lines[at]))
		}
		if !leaves || last < 0 {
			continue
		}
		out = append(out, taint.ValueAllowlist{Line: last + 1, Var: v})
	}
	return out
}

// pyIfHeader splits an if/elif line into its indentation, condition and
// whatever follows the colon on the same line. The colon is found outside
// strings and brackets, so a literal that holds one does not split the header.
func pyIfHeader(line string) (indent, cond, rest string, ok bool) {
	indent = line[:pyIndent(line)]
	head := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(head, "elif"):
		head = head[len("elif"):]
	case strings.HasPrefix(head, "if"):
		head = head[len("if"):]
	default:
		return "", "", "", false
	}
	if head == "" || !(head[0] == ' ' || head[0] == '\t' || head[0] == '(') {
		return "", "", "", false
	}
	depth := 0
	var quote byte
	for i := 0; i < len(head); i++ {
		c := head[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == ':' && depth == 0:
			cond = strings.TrimSpace(head[:i])
			rest = strings.TrimSpace(head[i+1:])
			if strings.HasPrefix(rest, "#") {
				rest = ""
			}
			return indent, cond, rest, cond != ""
		}
	}
	return "", "", "", false
}

// pyElseRest is the text after the colon of an `else:` line.
func pyElseRest(line string) string {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "else") {
		return ""
	}
	rest := strings.TrimSpace(trimmed[len("else"):])
	if !strings.HasPrefix(rest, ":") {
		return ""
	}
	rest = strings.TrimSpace(rest[1:])
	if strings.HasPrefix(rest, "#") {
		return ""
	}
	return rest
}

// pyMemberTest reports the bare variable and collection of a condition that is
// nothing but membership tests of the same variable, and whether the true
// branch means the value IS one of the collection's literals. The whole
// condition must be the tests: an `and` beside them means leaving says nothing
// about the value, and a test of a different variable pins nothing.
func pyMemberTest(cond string) (v, coll string, allowsWhenTrue, ok bool) {
	cond = trimParens(cond)
	terms := splitTop(cond, " or ")
	if len(terms) == 1 {
		terms = splitTop(cond, " and ")
	}
	for _, term := range terms {
		tv, tc, allows, ok := pySingleMemberTest(term)
		if !ok || (v != "" && tv != v) {
			return "", "", false, false
		}
		v, coll, allowsWhenTrue = tv, tc, allows
	}
	return v, coll, allowsWhenTrue, v != ""
}

// pySingleMemberTest reports the bare variable and collection of one
// membership test, and whether the true branch means the value IS one of the
// collection's literals.
func pySingleMemberTest(cond string) (v, coll string, allowsWhenTrue, ok bool) {
	cond = trimParens(cond)
	negated := false
	if strings.HasPrefix(cond, "not ") || strings.HasPrefix(cond, "not(") {
		negated = true
		cond = trimParens(strings.TrimSpace(cond[len("not"):]))
	}
	at, kw := pyTopFind(cond, "not in")
	isNotIn := at >= 0
	if !isNotIn {
		at, kw = pyTopFind(cond, "in")
	}
	if at < 0 {
		return "", "", false, false
	}
	left := strings.TrimSpace(cond[:at])
	right := strings.TrimSpace(cond[at+len(kw):])
	if !pyBareIdent.MatchString(left) || right == "" {
		return "", "", false, false
	}
	if negated {
		isNotIn = !isNotIn
	}
	return left, right, !isNotIn, true
}

// pyTopFind returns the offset of the first word phrase at the top level of s
// (outside strings and brackets), or -1. Whole words only.
func pyTopFind(s, phrase string) (int, string) {
	for i := 0; i+len(phrase) <= len(s); i++ {
		if !pyWordAt(s, i, phrase) {
			continue
		}
		if pyAtTopLevel(s, i) {
			return i, phrase
		}
	}
	return -1, ""
}

// pyWordAt reports whether phrase stands at i in s on word boundaries.
func pyWordAt(s string, i int, phrase string) bool {
	if !strings.HasPrefix(s[i:], phrase) {
		return false
	}
	if i > 0 && isIdentByte(s[i-1]) {
		return false
	}
	end := i + len(phrase)
	return end >= len(s) || !isIdentByte(s[end])
}

// pyAtTopLevel reports whether offset i is outside string literals and brackets.
func pyAtTopLevel(s string, i int) bool {
	depth := 0
	var quote byte
	for j := 0; j < i && j < len(s); j++ {
		c := s[j]
		switch {
		case quote != 0:
			if c == '\\' {
				j++
			} else if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		}
	}
	return depth == 0 && quote == 0
}

// pyBranchLeaves scans the branch that follows the header on line at, whose
// header stands at indent, and reports the 0-based index of the branch's last
// statement and whether that statement leaves. inline is whatever followed the
// colon on the header's own line.
func pyBranchLeaves(lines []string, at, indent int, inline string) (int, bool) {
	if inline != "" {
		return at, pyLeavesRe.MatchString(inline)
	}
	last, lastLine := "", -1
	for j := at + 1; j < len(lines); j++ {
		s := strings.TrimSpace(lines[j])
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if pyIndent(lines[j]) <= indent {
			break
		}
		last, lastLine = s, j
	}
	return lastLine, lastLine >= 0 && pyLeavesRe.MatchString(last)
}

// pyElseAt returns the line of the `else` that belongs to the if at indent,
// scanning from from, or -1 when the if has none.
func pyElseAt(lines []string, from, indent int) int {
	for j := from; j < len(lines); j++ {
		s := strings.TrimSpace(lines[j])
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if pyIndent(lines[j]) < indent {
			return -1
		}
		if pyIndent(lines[j]) > indent {
			continue
		}
		if strings.HasPrefix(s, "else") && strings.HasPrefix(strings.TrimSpace(s[len("else"):]), ":") {
			return j
		}
		return -1
	}
	return -1
}

// pyFixedCollection reports whether coll is a collection of the code's own
// literals: written inline, bound once to literals only, or the values of an
// enum this file defines with literal members. Anything else -- a parameter, a
// value from the request, a name this cannot read -- is no check.
func pyFixedCollection(text, coll string) bool {
	coll = strings.TrimSpace(coll)
	for {
		m := pyCallWrap.FindStringSubmatch(coll)
		if m == nil {
			break
		}
		coll = strings.TrimSpace(m[1])
	}
	if coll == "" {
		return false
	}
	if i := strings.IndexAny(coll, "[{("); i == 0 {
		end := closeAt(coll, i)
		if end != len(coll) {
			return false
		}
		body := coll[i+1 : end-1]
		if pyEnumComp.MatchString(coll) {
			m := pyEnumComp.FindStringSubmatch(coll)
			if m[1] != m[2] {
				return false // the comprehension reads a different variable's value
			}
			return pyLiteralEnum(text, m[3])
		}
		return literalBody(body)
	}
	if !pyBareIdent.MatchString(coll) {
		return false
	}
	if pyNameIsParam(text, coll) {
		return false
	}
	return isLiteralCollection(text, coll)
}

// pyNameIsParam reports whether name stands in any function's parameter list,
// which shadows a module-level constant the guard would otherwise trust.
func pyNameIsParam(text, name string) bool {
	for _, m := range pyDefParams.FindAllStringSubmatch(text, -1) {
		for _, p := range strings.Split(m[1], ",") {
			p = strings.TrimSpace(p)
			if i := strings.IndexAny(p, ":="); i >= 0 {
				p = strings.TrimSpace(p[:i])
			}
			if p == name {
				return true
			}
		}
	}
	return false
}

// pyLiteralEnum reports whether text defines a class named name whose base is
// an Enum and whose members are all literals.
func pyLiteralEnum(text, name string) bool {
	re := regexp.MustCompile(strings.Replace(pyEnumClass, "%s", regexp.QuoteMeta(name), 1))
	m := re.FindStringSubmatchIndex(text)
	if m == nil {
		return false
	}
	if !pyEnumBase.MatchString(text[m[2]:m[3]]) {
		return false
	}
	rest := text[m[1]:]
	lines := strings.Split(rest, "\n")
	// The class body is the lines indented under the header, up to a line at
	// the header's own column that is not blank.
	members := 0
	indent := -1
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if indent < 0 {
			if pyIndent(line) == 0 {
				return false // the header holds no body
			}
			indent = pyIndent(line)
		}
		if pyIndent(line) < indent {
			break
		}
		mm := pyEnumMember.FindStringSubmatch(s)
		if mm == nil {
			return false
		}
		// A member's value must be a literal and nothing else.
		if !literalBody(mm[2]) {
			return false
		}
		members++
	}
	return members > 0
}

// attachValueAllowlists gives each guard to the unit holding the closest
// statement at or before it: the guard's own scope.
func attachValueAllowlists(units []taint.Unit, guards []taint.ValueAllowlist) {
	for _, g := range guards {
		best, bestLine := -1, 0
		for ui := range units {
			for _, st := range units[ui].Stmts {
				if st.Line <= g.Line && st.Line > bestLine {
					best, bestLine = ui, st.Line
				}
			}
		}
		if best >= 0 {
			units[best].ValueAllowlists = append(units[best].ValueAllowlists, g)
		}
	}
}
