package engine

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// A check written as a guard: `if (<cond>) { … return; }`. After it cond is false,
// but only as far as the block it stands in goes: the same guard inside
// `if (strict) { … }`, a callback or a try says nothing about what follows that
// block. leavingIfs finds the guards and where each stops counting. What it can't
// place (an `else if`, a guard under an `if` without braces or in a switch, one in
// a comment or a string) it leaves out: an unread check is no check.
type leavingIf struct {
	cond string // as written, comments blanked
	// or splits cond into its alternatives, and into its conjuncts.
	or, and string
	// literalFor is the variable the branch gives a literal instead of leaving
	// (`kind = "photo"`), or "".
	literalFor string
	line       int // 1-based line the branch ends on
	until      int // 1-based last line of the block the guard stands in
}

const (
	maxCondition = 2000 // bytes read for one condition
	maxBranch    = 4000 // bytes read for one branch
)

var (
	leavesRe     = regexp.MustCompile(`^(?:return|throw|raise|continue|next|panic|exit|die)\b|^(?:abort|process\.exit|Deno\.exit|sys\.exit|os\._exit|os\.Exit|System\.exit|Environment\.Exit|log\.Fatal(?:f|ln)?)\s*\(|\band\s+return$`)
	literalSetRe = regexp.MustCompile(`^(\$?[A-Za-z_]\w*)\s*=\s*` + selLit + `$`)
	branchingRe  = regexp.MustCompile(`\b(?:if|elseif|elsif|for|foreach|while|switch|catch|using|lock|when|with|synchronized)\s*$`)
	casesRe      = regexp.MustCompile(`\b(?:switch|select|when|match)\b[^{};]*$`)
)

func leavingIfs(lang lexctx.Lang, content []byte) []leavingIf {
	regions := lexctx.Classify(lang, content)
	mask, text := blanked(content, regions, true), blanked(content, regions, false)
	switch lang {
	case lexctx.LangPython, lexctx.LangRuby:
		return indentedIfs(lang, text, mask)
	case lexctx.LangJavaScript, lexctx.LangJava, lexctx.LangKotlin, lexctx.LangCSharp, lexctx.LangGo, lexctx.LangPHP,
		lexctx.LangGroovy, lexctx.LangScala, lexctx.LangDart, lexctx.LangRust, lexctx.LangSwift:
		return bracedIfs(text, mask)
	}
	return nil
}

// blanked is content with its comments, and with strings those too, as spaces.
func blanked(content []byte, regions []lexctx.Region, strs bool) string {
	out := bytes.Clone(content)
	for _, r := range regions {
		if r.Kind == lexctx.KindCode || (r.Kind == lexctx.KindString && !strs) {
			continue
		}
		for i := r.Start; i < r.End; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return string(out)
}

// branchLeaves reports whether a branch's last statement leaves, or which variable
// it sets to a literal.
func branchLeaves(text, mask string) (literalFor string, ok bool) {
	from, to := lastStatement(mask)
	if leavesRe.MatchString(strings.TrimSpace(mask[from:to])) {
		return "", true
	}
	if m := literalSetRe.FindStringSubmatch(strings.TrimSpace(text[from:to])); m != nil {
		return m[1], true
	}
	return "", false
}

// lastStatement returns the span of the last statement at the top level of mask, up
// to its end in the text, where a literal is blank in the mask. A
// line that goes on with an operator (`.end()`) belongs to the one before it.
func lastStatement(mask string) (from, to int) {
	depth, start := 0, 0
	end := func(i int) {
		if s := strings.TrimLeft(mask[start:i], " \t\r\n"); strings.TrimSpace(s) != "" {
			if to == 0 || !strings.ContainsRune(".?:&|+-*/=,)", rune(s[0])) {
				from = i - len(s)
			}
			to = i
		}
		start = i + 1
	}
	for i := 0; i < len(mask); i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ';', '\n':
			if depth == 0 {
				end(i)
			}
		}
	}
	end(len(mask))
	return from, to
}

// closingBracket returns the index of the bracket closing the one at open, within
// limit bytes, or -1.
func closingBracket(mask string, open, limit int) int {
	depth := 0
	for i := open; i < min(len(mask), open+limit); i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// bracedIfs reads the languages whose blocks are in braces, in one pass.
func bracedIfs(text, mask string) []leavingIf {
	type block struct {
		cases bool  // the body of a switch, whose cases have no braces
		ifs   []int // guards standing directly in it
	}
	var out []leavingIf
	blocks := []block{{}}
	line, statement := 1, 0 // statement: where the text before a `{` begins
	for i := 0; i < len(mask); i++ {
		switch mask[i] {
		case '\n':
			line++
		case ';':
			statement = i + 1
		case '{':
			blocks = append(blocks, block{cases: casesRe.MatchString(mask[max(statement, i-200):i])})
			statement = i + 1
		case '}':
			for _, k := range blocks[len(blocks)-1].ifs {
				out[k].until = line
			}
			if blocks = blocks[:len(blocks)-1]; len(blocks) == 0 {
				blocks = append(blocks, block{})
			}
			statement = i + 1
		case 'i':
			here := &blocks[len(blocks)-1]
			if here.cases || !keywordAt(mask, i, "if") || !startsStatement(text, mask, i) {
				continue
			}
			if g, ok := bracedIf(text, mask, i, line); ok {
				here.ifs = append(here.ifs, len(out))
				out = append(out, g)
			}
		}
	}
	for i := range out {
		if out[i].until == 0 {
			out[i].until = line
		}
	}
	return out
}

func keywordAt(s string, i int, word string) bool {
	end := i + len(word)
	return strings.HasPrefix(s[i:], word) && (i == 0 || !isIdentByte(s[i-1]) && s[i-1] != '.' && s[i-1] != '$') &&
		(end == len(s) || !isIdentByte(s[end]))
}

// startsStatement reports whether the `if` at i is a statement of the block around
// it, not the body of another one or a part of an expression.
func startsStatement(text, mask string, i int) bool {
	p := i - 1
	for p >= 0 && (text[p] == ' ' || text[p] == '\t' || text[p] == '\r' || text[p] == '\n') {
		p--
	}
	if p < 0 || mask[p] == ';' || mask[p] == '{' || mask[p] == '}' {
		return true
	}
	if !strings.Contains(text[p:i], "\n") {
		return false
	}
	switch c := mask[p]; {
	case c == ')':
		depth := 0
		for o := p; o >= max(0, p-maxCondition); o-- {
			switch mask[o] {
			case ')':
				depth++
			case '(':
				depth--
				if depth == 0 {
					return !branchingRe.MatchString(mask[max(0, o-20):o])
				}
			}
		}
		return false
	case isIdentByte(c):
		w := p
		for w >= 0 && isIdentByte(mask[w]) {
			w--
		}
		word := mask[w+1 : p+1]
		return word != "else" && word != "do" && word != "return"
	}
	return mask[p] == ']' || strings.IndexByte("'\"`>", text[p]) >= 0
}

func bracedIf(text, mask string, at, line int) (leavingIf, bool) {
	open := at + 2
	for open < len(mask) && (mask[open] == ' ' || mask[open] == '\t') {
		open++
	}
	if open >= len(mask) {
		return leavingIf{}, false
	}
	from, to, body := open, 0, 0
	if mask[open] == '(' {
		to = closingBracket(mask, open, maxCondition)
		from, body = open+1, to+1
	}
	if rest := strings.TrimLeft(mask[max(body, 0):min(len(mask), max(body, 0)+maxCondition)], " \t\r\n"); mask[open] != '(' || strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "||") {
		// Go, Rust, Swift: the condition runs to the brace at its own level.
		from, to = open, -1
		depth := 0
		for i := open; i < min(len(mask), open+maxCondition); i++ {
			if c := mask[i]; c == '(' || c == '[' || c == '{' && depth > 0 {
				depth++
			} else if c == ')' || c == ']' || c == '}' {
				depth--
			} else if c == '{' {
				to, body = i, i
				break
			}
		}
	}
	if to < 0 {
		return leavingIf{}, false
	}
	for body < len(mask) && (mask[body] == ' ' || mask[body] == '\t' || mask[body] == '\r' || mask[body] == '\n') {
		body++
	}
	end := body
	if body < len(mask) && mask[body] == '{' {
		if end = closingBracket(mask, body, maxBranch); end < 0 {
			return leavingIf{}, false
		}
		body++
	} else {
		for depth := 0; end < min(len(mask), body+maxBranch); end++ {
			if c := mask[end]; c == '(' || c == '[' || c == '{' {
				depth++
			} else if c == ')' || c == ']' || c == '}' {
				depth--
				if depth < 0 {
					break
				}
			} else if depth == 0 && (c == ';' || c == '\n') {
				break
			}
		}
	}
	literalFor, ok := branchLeaves(text[body:end], mask[body:end])
	return leavingIf{
		cond: text[from:to], or: "||", and: "&&", literalFor: literalFor,
		line: line + strings.Count(mask[at:end], "\n"),
	}, ok
}

// indentedIfs reads Python, whose blocks are its indentation, and Ruby, where they
// follow it by convention.
func indentedIfs(lang lexctx.Lang, text, mask string) []leavingIf {
	type open struct{ indent, at int }
	var out []leavingIf
	var stack []open
	starts := lineStartsOf([]byte(mask))
	lineEnd := func(l int) int {
		if l+1 < len(starts) {
			return starts[l+1] - 1
		}
		return len(mask)
	}
	depth := 0
	for l := range starts {
		code := mask[starts[l]:lineEnd(l)]
		trimmed := strings.TrimLeft(code, " \t")
		indent := len(code) - len(trimmed)
		goesOn := depth > 0
		depth = max(0, depth+bracketBalance(code))
		if goesOn || strings.TrimSpace(trimmed) == "" {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent > indent {
			out[stack[len(stack)-1].at].until = l
			stack = stack[:len(stack)-1]
		}
		var g leavingIf
		var ok bool
		if lang == lexctx.LangRuby {
			g, ok = rubyIf(text, mask, starts, l, indent)
		} else {
			g, ok = pythonIf(text, mask, starts, l, indent)
		}
		if ok {
			stack = append(stack, open{indent, len(out)})
			out = append(out, g)
		}
	}
	for _, o := range stack {
		out[o.at].until = len(starts)
	}
	return out
}

func bracketBalance(code string) int {
	n := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			n++
		case ')', ']', '}':
			n--
		}
	}
	return n
}

func pythonIf(text, mask string, starts []int, l, indent int) (leavingIf, bool) {
	at := starts[l] + indent
	if !keywordAt(mask, at, "if") {
		return leavingIf{}, false
	}
	depth, colon := 0, -1
	for i := at; i < min(len(mask), at+maxCondition) && colon < 0; i++ {
		switch mask[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 {
				colon = i
			}
		}
	}
	if colon < 0 {
		return leavingIf{}, false
	}
	g := leavingIf{cond: text[at+2 : colon], or: " or ", and: " and "}
	var ok bool
	g.line, g.literalFor, ok = indentedBranch(text, mask, starts, l, indent, colon+1)
	return g, ok
}

// indentedBranch reads the branch that starts at from, after the header that began
// on line l, and returns the 1-based line it ends on.
func indentedBranch(text, mask string, starts []int, l, indent, from int) (line int, literalFor string, ok bool) {
	for l+1 < len(starts) && starts[l+1] <= from {
		l++
	}
	end := len(mask)
	if l+1 < len(starts) {
		end = starts[l+1] - 1
	}
	if strings.TrimSpace(mask[from:end]) != "" { // on the header's own line
		literalFor, ok = branchLeaves(text[from:end], mask[from:end])
		return l + 1, literalFor, ok
	}
	depth, body, last, lastEnd := 0, -1, 0, 0
	for j := l + 1; j < len(starts) && starts[j]-from < maxBranch; j++ {
		end := len(mask)
		if j+1 < len(starts) {
			end = starts[j+1] - 1
		}
		code := mask[starts[j]:end]
		trimmed := strings.TrimLeft(code, " \t")
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		in := len(code) - len(trimmed)
		if depth == 0 {
			if in <= indent {
				break
			}
			if body < 0 {
				body = in
			}
			if in == body {
				last = starts[j]
			}
		}
		depth = max(0, depth+bracketBalance(code))
		line, lastEnd = j+1, end
	}
	if body < 0 {
		return 0, "", false
	}
	// A deeper line after the last statement of the body is that statement's own
	// body: `if strict:` does not leave, whatever stands in it.
	literalFor, ok = branchLeaves(text[last:lastEnd], mask[last:lastEnd])
	if strings.HasSuffix(strings.TrimSpace(firstLine(mask[last:lastEnd])), ":") {
		ok = false
	}
	return line, literalFor, ok
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

var rubyModifier = regexp.MustCompile(`\s(if|unless)\s`)

func rubyIf(text, mask string, starts []int, l, indent int) (leavingIf, bool) {
	at, end := starts[l]+indent, len(mask)
	if l+1 < len(starts) {
		end = starts[l+1] - 1
	}
	g := leavingIf{or: "||", and: "&&", line: l + 1}
	for _, word := range []string{"if", "unless"} {
		if !keywordAt(mask, at, word) {
			continue
		}
		from := at + len(word)
		g.cond = strings.TrimSuffix(strings.TrimSpace(text[from:end]), " then")
		if word == "unless" {
			g.cond = "!(" + g.cond + ")"
		}
		var ok bool
		g.line, g.literalFor, ok = indentedBranch(text, mask, starts, l, indent, end)
		return g, ok
	}
	ms := rubyModifier.FindAllStringSubmatchIndex(mask[at:end], -1)
	if ms == nil {
		return leavingIf{}, false
	}
	m := ms[len(ms)-1]
	g.cond = strings.TrimSpace(text[at+m[1] : end])
	if mask[at+m[2]:at+m[3]] == "unless" {
		g.cond = "!(" + g.cond + ")"
	}
	var ok bool
	g.literalFor, ok = branchLeaves(text[at:at+m[0]], mask[at:at+m[0]])
	return g, ok
}
