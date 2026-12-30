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
	// set is what the branch does instead of leaving, or empty.
	set   literalSet
	line  int // 1-based line the branch ends on
	pos   int // where the if stands in the file
	until int // 1-based last line of the block the guard stands in
	// For allIfs: the line it begins on, its branch, whether an else
	// follows, and the header of the block it stands in with its line.
	at        int
	body      string
	otherwise bool
	within    string
	from      int
}

const (
	maxCondition = 2000 // bytes read for one condition
	maxBranch    = 4000 // bytes read for one branch
)

var (
	literalSetRe = regexp.MustCompile(`^(\$?[A-Za-z_]\w*)\s*=\s*` + selLit + `$`)
	branchingRe  = regexp.MustCompile(`\b(?:if|elseif|elsif|for|foreach|while|switch|catch|using|lock|when|with|synchronized)\s*$`)
	casesRe      = regexp.MustCompile(`\b(?:switch|select|when|match)\b[^{};]*$`)
	// headRe is a statement without braces whose body is still to come.
	headRe        = regexp.MustCompile(`(?s)^(?:else\s+)?(?:if|for|foreach|while|using|lock)\b.*\)$|(?:^|\s)(?:else|do)$`)
	rubySometimes = regexp.MustCompile(`\s(?:if|unless)\s`)
	importsAbort  = regexp.MustCompile(`(?m)^from\s+(?:flask|quart|werkzeug\.exceptions|bottle)\s+import\b.*\babort\b`)
)

// leaves is what ends the function, or the round of a loop, in each language: its own
// keywords, and calls that can only be the standard ones. `next(err)`, or a function
// that is merely called exit, comes back.
var leaves = map[lexctx.Lang]*regexp.Regexp{
	lexctx.LangPython:     regexp.MustCompile(`^(?:return|raise|continue)\b|^(?:sys\.exit|os\._exit)\s*\(`),
	lexctx.LangRuby:       regexp.MustCompile(`^(?:return|raise|next)\b|\band\s+return$`),
	lexctx.LangJavaScript: regexp.MustCompile(`^(?:return|throw|continue)\b|^(?:process|Deno)\.exit\s*\(`),
	lexctx.LangJava:       jvmLeaves,
	lexctx.LangKotlin:     jvmLeaves,
	lexctx.LangGroovy:     jvmLeaves,
	lexctx.LangScala:      jvmLeaves,
	lexctx.LangCSharp:     regexp.MustCompile(`^(?:return|throw|continue|yield\s+break)\b|^Environment\.Exit\s*\(`),
	lexctx.LangGo:         regexp.MustCompile(`^(?:return|continue)\b|^(?:os\.Exit|log\.Fatal(?:f|ln)?)\s*\(`),
	lexctx.LangPHP:        regexp.MustCompile(`^(?:return|throw|continue|exit|die)\b`),
	lexctx.LangDart:       regexp.MustCompile(`^(?:return|throw|continue)\b`),
	lexctx.LangRust:       regexp.MustCompile(`^(?:return|continue)\b|^panic!|^std::process::exit\s*\(`),
	lexctx.LangSwift:      regexp.MustCompile(`^(?:return|throw|continue)\b`),
}

var jvmLeaves = regexp.MustCompile(`^(?:return|throw|continue)\b|^System\.exit\s*\(`)

func leavingIfs(lang lexctx.Lang, content []byte) []leavingIf { return readIfs(lang, content, false) }

// allIfs returns, in the languages whose checks are read, the ifs that do not leave too.
func allIfs(lang lexctx.Lang, content []byte) []leavingIf {
	if lang == lexctx.LangRuby {
		return nil
	}
	return readIfs(lang, content, true)
}

func readIfs(lang lexctx.Lang, content []byte, all bool) []leavingIf {
	regions := lexctx.Classify(lang, content)
	b := branches{lang: lang, leaves: leaves[lang], all: all}
	mask, text := blanked(content, regions, true), blanked(content, regions, false)
	b.abort = lang == lexctx.LangPython && importsAbort.MatchString(mask) && !strings.Contains(mask, "def abort")
	b.panic = lang == lexctx.LangGo && !strings.Contains(mask, "func panic")
	switch lang {
	case lexctx.LangPython, lexctx.LangRuby:
		return b.indentedIfs(text, mask)
	case lexctx.LangJavaScript, lexctx.LangJava, lexctx.LangKotlin, lexctx.LangCSharp, lexctx.LangGo, lexctx.LangPHP,
		lexctx.LangGroovy, lexctx.LangScala, lexctx.LangDart, lexctx.LangRust, lexctx.LangSwift:
		return b.bracedIfs(text, mask)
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

// branches says when a branch of one file leaves.
type branches struct {
	lang         lexctx.Lang
	leaves       *regexp.Regexp
	abort, panic bool // the framework's abort, Go's own panic
	all          bool // read ifs that do not leave, too
}

// leave reports whether a branch's last statement leaves, or which variable it sets to
// which literal.
func (b *branches) leave(text, mask string) (set literalSet, ok bool) {
	from, to := lastStatement(mask)
	last := strings.TrimSpace(mask[from:to])
	if b.lang == lexctx.LangRuby && rubySometimes.MatchString(last) {
		return literalSet{}, false
	}
	if b.leaves.MatchString(last) || b.abort && strings.HasPrefix(last, "abort(") || b.panic && strings.HasPrefix(last, "panic(") {
		return literalSet{}, true
	}
	if m := literalSetRe.FindStringSubmatch(strings.TrimSpace(text[from:to])); m != nil {
		return literalSet{m[1], m[2]}, true
	}
	return literalSet{}, false
}

// literalSet is a branch's `kind = "photo"`.
type literalSet struct{ to, literal string }

// lastStatement returns the span of the last statement at the top level of mask, up
// to its end in the text, where a literal is blank in the mask. A
// line that goes on with an operator (`.end()`) belongs to the one before it, and so does
// the body of an `if (x)` without braces.
func lastStatement(mask string) (from, to int) {
	depth, start := 0, 0
	bodyToCome := false
	end := func(i int) {
		if s := strings.TrimLeft(mask[start:i], " \t\r\n"); strings.TrimSpace(s) != "" {
			if to == 0 || !strings.ContainsRune(".?:&|+-*/=,)", rune(s[0])) && !bodyToCome {
				from = i - len(s)
			}
			to = i
			bodyToCome = headRe.MatchString(strings.TrimSpace(s))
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
func (b *branches) bracedIfs(text, mask string) []leavingIf {
	type block struct {
		cases bool  // the body of a switch, whose cases have no braces
		ifs   []int // guards standing directly in it
		head  string
		line  int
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
			blocks = append(blocks, block{cases: casesRe.MatchString(mask[max(statement, i-200):i]), head: strings.TrimSpace(mask[max(statement, i-200):i]), line: line})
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
			if here.cases || !keywordAt(mask, i, "if") || !startsStatement(b.lang, text, mask, i) {
				continue
			}
			if g, ok := b.bracedIf(text, mask, i, line); ok || b.all && g.or != "" {
				g.within, g.from, g.pos = here.head, here.line, i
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

var elseNext = regexp.MustCompile(`^[\s;}]*(?:else|elif)`)

func keywordAt(s string, i int, word string) bool {
	end := i + len(word)
	return strings.HasPrefix(s[i:], word) && (i == 0 || !isIdentByte(s[i-1]) && s[i-1] != '.' && s[i-1] != '$') &&
		(end == len(s) || !isIdentByte(s[end]))
}

// startsStatement reports whether the `if` at i is a statement of the block around
// it, not the body of another one or a part of an expression.
func startsStatement(lang lexctx.Lang, text, mask string, i int) bool {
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
		return word != "else" && word != "do" && (word != "return" || lang == lexctx.LangJavaScript) // there it ends with its line
	}
	return mask[p] == ']' || strings.IndexByte("'\"`>", text[p]) >= 0
}

func (b *branches) bracedIf(text, mask string, at, line int) (leavingIf, bool) {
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
	set, ok := b.leave(text[body:end], mask[body:end])
	return leavingIf{
		at: line, body: mask[body:end], otherwise: elseNext.MatchString(mask[end:min(len(mask), end+200)]),
		cond: text[from:to], or: "||", and: "&&", set: set,
		line: line + strings.Count(mask[at:end], "\n"),
	}, ok
}

// indentedIfs reads Python, whose blocks are its indentation, and Ruby, where they
// follow it by convention.
func (b *branches) indentedIfs(text, mask string) []leavingIf {
	type open struct{ indent, at int }
	type head struct {
		indent, line int
		code         string
	}
	var heads []head // the lines the current one stands under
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
		if goesOn && b.all && len(heads) > 0 {
			heads[len(heads)-1].code += code
		}
		if goesOn || strings.TrimSpace(trimmed) == "" {
			continue
		}
		for len(heads) > 0 && heads[len(heads)-1].indent >= indent {
			heads = heads[:len(heads)-1]
		}
		var under head
		if len(heads) > 0 {
			under = heads[len(heads)-1]
		}
		if b.all {
			heads = append(heads, head{indent, l + 1, trimmed})
		}
		for len(stack) > 0 && stack[len(stack)-1].indent > indent {
			out[stack[len(stack)-1].at].until = l
			stack = stack[:len(stack)-1]
		}
		var g leavingIf
		var ok bool
		if b.lang == lexctx.LangRuby {
			g, ok = b.rubyIf(text, mask, starts, l, indent)
		} else {
			g, ok = b.pythonIf(text, mask, starts, l, indent)
		}
		if ok || b.all && g.or != "" && g.line > 0 {
			g.at, g.within, g.from = l+1, under.code, under.line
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

func (b *branches) pythonIf(text, mask string, starts []int, l, indent int) (leavingIf, bool) {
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
	g := leavingIf{cond: text[at+2 : colon], or: " or ", and: " and ", pos: at}
	var ok bool
	g.line, g.set, ok = b.indentedBranch(text, mask, starts, l, indent, colon+1)
	if b.all && g.line > 0 {
		end := len(mask)
		if g.line < len(starts) {
			end = starts[g.line]
		}
		g.body = mask[colon+1 : end]
		g.otherwise = elseNext.MatchString(mask[end:min(len(mask), end+200)])
	}
	return g, ok
}

// indentedBranch reads the branch that starts at from, after the header that began
// on line l, and returns the 1-based line it ends on.
func (b *branches) indentedBranch(text, mask string, starts []int, l, indent, from int) (line int, set literalSet, ok bool) {
	for l+1 < len(starts) && starts[l+1] <= from {
		l++
	}
	end := len(mask)
	if l+1 < len(starts) {
		end = starts[l+1] - 1
	}
	if strings.TrimSpace(mask[from:end]) != "" { // on the header's own line
		set, ok = b.leave(text[from:end], mask[from:end])
		return l + 1, set, ok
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
		return 0, literalSet{}, false
	}
	// A deeper line after the last statement of the body is that statement's own
	// body: `if strict:` does not leave, whatever stands in it.
	set, ok = b.leave(text[last:lastEnd], mask[last:lastEnd])
	if strings.HasSuffix(strings.TrimSpace(firstLine(mask[last:lastEnd])), ":") {
		ok = false
	}
	return line, set, ok
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

var rubyModifier = regexp.MustCompile(`\s(if|unless)\s`)

func (b *branches) rubyIf(text, mask string, starts []int, l, indent int) (leavingIf, bool) {
	at, end := starts[l]+indent, len(mask)
	if l+1 < len(starts) {
		end = starts[l+1] - 1
	}
	g := leavingIf{or: "||", and: "&&", line: l + 1, pos: at}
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
		g.line, g.set, ok = b.indentedBranch(text, mask, starts, l, indent, end)
		return g, ok
	}
	ms := rubyModifier.FindAllStringSubmatchIndex(mask[at:end], -1)
	if ms == nil {
		return leavingIf{}, false
	}
	m := ms[len(ms)-1]
	g.pos = at + m[2]
	g.cond = strings.TrimSpace(text[at+m[1] : end])
	if mask[at+m[2]:at+m[3]] == "unless" {
		g.cond = "!(" + g.cond + ")"
	}
	var ok bool
	g.set, ok = b.leave(text[at:at+m[0]], mask[at:at+m[0]])
	return g, ok
}
