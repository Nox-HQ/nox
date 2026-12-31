package engine

import (
	"go/ast"
	"go/token"
	"maps"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nox-hq/nox/core/taint"
)

// A summary hands a parameter to the callers of a function only as itself, or built
// from it by copying and string operations. Beside a call that does something else
// -- `o.tool() + " " + to` -- the value is still itself; only inside one, as in
// `o.find(to)`, it is not (#1445).

// besideLimit is the length of an expression up to which it is read.
const besideLimit = 4000

// besideView answers which values stand beside the calls of one statement. The scanned
// code decides how deep and how crowded an expression is, so what is found out about a
// bracket or an offset is kept: the work grows with the length of the expression, not
// with depth times mentions. steps counts it, for the test that holds it to that.
type besideView struct {
	st      *taint.Statement
	expr    string
	clojure bool
	steps   int

	inner   []int32 // the innermost bracket open before each offset, or -1
	closing []int32 // the offset of the bracket that closes the one here, or -1

	carried []int8  // whether the bracket here and all around it hand on: 0 unknown, 1 yes, -1 no
	ends    []int32 // where the operand that goes on here ends, plus 1: 0 unknown, -1 asked something
	texts   []int8  // textHandsOn from here, like carried

	roundOpen []int32 // for ) and ], the bracket it closes when braces don't count, or -1
	heads     []int32 // how many choiceWords start a field before each offset

	after []int32 // Clojure: the offset after which the bracket here and all around it hand on
}

func newBesideView(lang string, st *taint.Statement) *besideView {
	return &besideView{st: st, expr: st.Expr, clojure: lang == "clojure"}
}

// holds reports whether the text of name goes into the value the statement assigns,
// outside every call that does not hand its argument on. False when the extractor
// carries nothing to tell it from.
func (b *besideView) holds(name string) bool {
	if len(b.expr) > besideLimit {
		return false
	}
	if b.st.Beside != nil {
		_, found := slices.BinarySearch(b.st.Beside, name)
		return found
	}
	b.steps += len(b.expr)
	for i := 0; i+len(name) <= len(b.expr); i++ {
		next := strings.Index(b.expr[i:], name)
		if next < 0 {
			return false
		}
		i += next
		b.steps++
		if !wordAt(b.expr, name, i) {
			continue
		}
		b.pairBrackets()
		if b.clojure && b.formHolds(i, i+len(name)) ||
			!b.clojure && b.ownValue(i, i+len(name)) && b.carriedOut(int(b.inner[i])) {
			return true
		}
	}
	return false
}

func wordAt(expr, name string, i int) bool {
	end := i + len(name)
	return end <= len(expr) && expr[i:end] == name &&
		(i == 0 || !isIdentPart(expr[i-1])) && (end == len(expr) || !isIdentPart(expr[end]))
}

// pairBrackets finds each bracket's partner and parent. Kinds are not told apart.
func (b *besideView) pairBrackets() {
	if b.inner != nil {
		return
	}
	n := len(b.expr)
	b.inner, b.closing = make([]int32, n), make([]int32, n)
	var open []int32
	for i := range n {
		b.steps++
		b.inner[i], b.closing[i] = -1, -1
		if len(open) > 0 {
			b.inner[i] = open[len(open)-1]
		}
		switch b.expr[i] {
		case '(', '[', '{':
			open = append(open, int32(i))
		case ')', ']', '}':
			if len(open) > 0 {
				b.closing[open[len(open)-1]] = int32(i)
				open = open[:len(open)-1]
			}
		}
	}
	if b.clojure {
		b.readForms()
		return
	}
	b.carried, b.ends, b.texts = make([]int8, n+1), make([]int32, n+1), make([]int8, n+1)
}

func (b *besideView) at(i int) byte {
	if i < 0 || i >= len(b.expr) {
		return 0
	}
	return b.expr[i]
}

// skipBlanks returns the first offset from i that holds none of blanks.
func (b *besideView) skipBlanks(i int, blanks string) int {
	for i < len(b.expr) && strings.IndexByte(blanks, b.expr[i]) >= 0 {
		b.steps++
		i++
	}
	return i
}

// before returns what stands before i, without the blanks at its end.
func (b *besideView) before(i int) string {
	for i > 0 && (b.expr[i-1] == ' ' || b.expr[i-1] == '\t') {
		b.steps++
		i--
	}
	return b.expr[:i]
}

func (b *besideView) firstWord(i int) string {
	end := i
	for end < len(b.expr) && isIdentPart(b.expr[end]) {
		b.steps++
		end++
	}
	return b.expr[i:end]
}

func (b *besideView) lastWord(before string) string {
	i := len(before)
	for i > 0 && isIdentPart(before[i-1]) {
		b.steps++
		i--
	}
	return before[i:]
}

// ownValue reports whether the operand that starts with the name at expr[start:end]
// gives its text: not a property of something else, not the target of a comparison or
// a condition, not asked something by a method.
func (b *besideView) ownValue(start, end int) bool {
	before := b.before(start)
	if strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "..") || strings.HasSuffix(before, "->") || strings.HasSuffix(before, "::") {
		return false
	}
	if strings.HasSuffix(before, ":") && len(before) == start && (start < 2 || !isIdentPart(b.expr[start-2])) {
		return false // :name, a symbol or a keyword
	}
	end, ok := b.operandEnd(end)
	return ok && !b.comparedBefore(before) && !b.comparedAfter(end) && b.textHandsOn(end)
}

const anyBlank = " \t\n\r"

// textHandsOn reports whether what is done to the text around a place is one of the
// handing-on methods. A literal is blank in the code view, so the rest of the text
// after the place at end is blanks and further places: `"v{a} of {b}".split()`.
func (b *besideView) textHandsOn(end int) bool {
	var passed []int
	answer := true
	for {
		b.steps++
		if b.texts[end] != 0 {
			answer = b.texts[end] > 0
			break
		}
		passed = append(passed, end)
		next := b.skipBlanks(end, anyBlank)
		if next == end || next == len(b.expr) {
			break
		}
		if b.expr[next] == '.' {
			_, answer = b.operandEnd(end)
			break
		}
		if place := b.placeAt(next); place >= 0 {
			if b.closing[place] < 0 {
				break
			}
			end = int(b.closing[place]) + 1
			continue
		}
		if !isIdentStart(b.expr[next]) {
			break
		}
		word := b.firstWord(next)
		if comparingWords[word] || conditionWords[word] || valueWords[word] {
			break
		}
		end = next + len(word)
	}
	for _, i := range passed {
		b.texts[i] = sign(answer)
	}
	return answer
}

// placeAt returns the bracket of the place in a text that starts at i, or -1.
func (b *besideView) placeAt(i int) int {
	switch b.at(i) {
	case '{':
		return i
	case '$', '#', '\\':
		if next := b.at(i + 1); next == '{' || next == '(' {
			return i + 1
		}
	}
	return -1
}

func sign(yes bool) int8 {
	if yes {
		return 1
	}
	return -1
}

// operandEnd follows properties, indexes and handing-on methods from end. False when
// the operand is called or asked something.
func (b *besideView) operandEnd(end int) (int, bool) {
	var passed []int
	answer := int32(-1)
	for {
		b.steps++
		if b.ends[end] != 0 {
			answer = b.ends[end]
			break
		}
		passed = append(passed, end)
		next, more := b.operandStep(end)
		if next < 0 {
			break
		}
		if !more {
			answer = int32(next) + 1
			break
		}
		end = next
	}
	for _, i := range passed {
		b.ends[i] = answer
	}
	return int(answer) - 1, answer > 0
}

// operandStep goes one property, index or method on: to where, and whether the operand
// may go on from there. -1 when it is called or asked something.
func (b *besideView) operandStep(end int) (next int, more bool) {
	if dot := b.skipBlanks(end, anyBlank); dot > end && b.at(dot) == '.' && isIdentPart(b.at(dot+1)) {
		end = dot // the literal's quote, or a chain over lines
	}
	switch b.at(end) {
	case '(':
		return -1, false
	case '[':
		if b.closing[end] < 0 {
			return -1, false
		}
		return int(b.closing[end]) + 1, true
	}
	rest, dot := b.expr[end:], 0
	for _, op := range []string{"?.", "!!.", "!.", "->", "."} {
		if strings.HasPrefix(rest, op) && !strings.HasPrefix(rest, "..") {
			dot = len(op)
			break
		}
	}
	if dot == 0 || !isIdentPart(b.at(end+dot)) {
		return end, false
	}
	member := b.firstWord(end + dot)
	end += dot + len(member)
	if b.at(end) != '(' {
		return end, true
	}
	if !handingOnCalls[member] || b.closing[end] < 0 {
		return -1, false
	}
	return int(b.closing[end]) + 1, true
}

var comparingWords = map[string]bool{
	"is": true, "in": true, "eq": true, "ne": true, "lt": true, "gt": true, "le": true, "ge": true,
	"instanceof": true, "as?": true, "matches": true, "isnot": true,
}

// conditionWords open a condition without a bracket around it.
var conditionWords = map[string]bool{
	"if": true, "elif": true, "unless": true, "while": true, "until": true, "when": true, "match": true, "switch": true, "not": true,
}

func (b *besideView) comparedBefore(before string) bool {
	for _, op := range []string{"==", "!=", "<=", ">=", "=~", "!~"} {
		if strings.HasSuffix(before, op) {
			return true
		}
	}
	if n := len(before); n > 0 && (before[n-1] == '!' || before[n-1] == '<' && !strings.HasSuffix(before, "<<") ||
		before[n-1] == '>' && !strings.HasSuffix(before, "<>") && !strings.HasSuffix(before, "=>")) {
		return true
	}
	word := b.lastWord(before)
	return comparingWords[word] || conditionWords[word]
}

func (b *besideView) comparedAfter(end int) bool {
	at := b.skipBlanks(end, " \t")
	after := b.expr[at:]
	for _, joins := range []string{"<>", "<<", "??", "?:"} {
		if strings.HasPrefix(after, joins) {
			return false
		}
	}
	for _, op := range []string{"=", "!=", "!~", "<", ">", "?", "&&", "->"} {
		if strings.HasPrefix(after, op) {
			return true // compared, a condition, or a lambda's parameter
		}
	}
	word := b.firstWord(at)
	return comparingWords[word] || word == "and" || word == "not"
}

// carriedOut reports whether the bracket at open and every one around it hand on what
// they hold.
func (b *besideView) carriedOut(open int) bool {
	var passed []int
	answer := true
	for ; open >= 0; open = int(b.inner[open]) {
		b.steps++
		if b.carried[open] != 0 {
			answer = b.carried[open] > 0
			break
		}
		passed = append(passed, open)
	}
	for _, k := range slices.Backward(passed) {
		answer = answer && b.bracketHandsOn(k) && b.groupHandsOn(k)
		b.carried[k] = sign(answer)
	}
	return answer
}

// groupHandsOn looks at what is done to the whole of a bracket: `(a + b).split()`.
func (b *besideView) groupHandsOn(open int) bool {
	if b.closing[open] < 0 {
		return true
	}
	end, ok := b.operandEnd(int(b.closing[open]) + 1)
	return ok && (b.expr[open] != '{' || b.textHandsOn(end))
}

// valueWords may stand before a bracket that groups, not calls.
var valueWords = map[string]bool{
	"return": true, "and": true, "or": true, "else": true, "then": true, "do": true, "yield": true, "await": true, "try": true, "new": true,
}

func (b *besideView) bracketHandsOn(open int) bool {
	before := b.before(open)
	adjacent := before != "" && len(before) == open
	word := b.lastWord(before)
	switch b.expr[open] {
	case '(':
		if word != "" {
			owner := b.lastWord(strings.TrimSuffix(strings.TrimSuffix(before, word), "."))
			return handingOnCalls[word] || valueWords[word] || handingOnCalls[owner+"."+word]
		}
		if strings.HasSuffix(before, "!") {
			return false // a truth value
		}
		// The call of a call's result, of an element, or of a generic function.
		return !adjacent || !strings.ContainsRune(")]}>", rune(before[len(before)-1]))
	case '[':
		if word != "" {
			return valueWords[word] // else an index
		}
		return !adjacent || !strings.ContainsRune(")]}", rune(before[len(before)-1]))
	}
	// A brace: a place in a text, a block of a choice, a literal, or a function's body.
	if adjacent && strings.ContainsRune("$#\\", rune(before[len(before)-1])) {
		return true
	}
	if word != "" && valueWords[word] {
		return true
	}
	if word != "" || strings.HasSuffix(before, ")") {
		return !adjacent && b.choiceHeader(len(before))
	}
	return !strings.HasSuffix(before, "=>") && !strings.HasSuffix(before, "->") && !strings.HasSuffix(before, "]")
}

// choiceHeader reports whether expr[:end] ends in the head of an if or a match, whose
// block gives the value: `if ok {`, not `list.map {`.
func (b *besideView) choiceHeader(end int) bool {
	b.readHeads()
	start := end
scan:
	for start > 0 {
		b.steps++
		switch b.expr[start-1] {
		case ')', ']':
			start = max(int(b.roundOpen[start-1]), 0) // over the whole bracket
		case '(', '[', '{', '}', ';', ',':
			break scan
		default:
			start--
		}
	}
	return b.heads[end] > b.heads[start] || start > 0 && choiceWordAt(b.expr, start)
}

// readHeads prepares choiceHeader.
func (b *besideView) readHeads() {
	if b.heads != nil {
		return
	}
	n := len(b.expr)
	b.roundOpen, b.heads = make([]int32, n), make([]int32, n+1)
	var open []int32
	for i := range n {
		b.steps++
		b.roundOpen[i] = -1
		switch b.expr[i] {
		case '(', '[':
			open = append(open, int32(i))
		case ')', ']':
			if len(open) > 0 {
				b.roundOpen[i] = open[len(open)-1]
				open = open[:len(open)-1]
			}
		}
	}
	blank := true
	for i, r := range b.expr {
		if blank && choiceWordAt(b.expr, i) {
			b.heads[i+1] = 1
		}
		blank = unicode.IsSpace(r)
	}
	for i := range n {
		b.heads[i+1] += b.heads[i]
	}
}

// choiceWordAt reports whether a word that opens a choice stands at i, alone or before
// its bracket.
func choiceWordAt(expr string, i int) bool {
	for _, w := range []string{"if", "match", "when", "switch", "unless"} {
		if strings.HasPrefix(expr[i:], w) {
			next, _ := utf8.DecodeRuneInString(expr[i+len(w):])
			return i+len(w) == len(expr) || next == '(' || unicode.IsSpace(next)
		}
	}
	return false
}

// formHolds is ownValue and carriedOut for Clojure, where a call names its function
// first.
func (b *besideView) formHolds(start, end int) bool {
	if start > 0 && strings.IndexByte(":-./?!*", b.expr[start-1]) >= 0 || end < len(b.expr) && strings.IndexByte("-./?!*", b.expr[end]) >= 0 {
		return false
	}
	open := int(b.inner[start])
	if open < 0 {
		return true
	}
	if b.expr[open] == '(' && len(b.before(start)) == open+1 {
		return false // the name is what is called
	}
	return start > int(b.after[open])
}

// readForms finds for each bracket from where on it hands on what it holds.
func (b *besideView) readForms() {
	n := len(b.expr)
	blankFrom := make([]int32, n+1) // the next blank
	blankFrom[n] = int32(n)
	for i := n - 1; i >= 0; i-- {
		b.steps++
		blankFrom[i] = blankFrom[i+1]
		if b.expr[i] == ' ' || b.expr[i] == '\t' {
			blankFrom[i] = int32(i)
		}
	}
	b.after = make([]int32, n)
	for i := range n {
		b.after[i] = -1
		switch b.expr[i] {
		case '(':
			b.after[i] = b.formHandsOnAfter(i, blankFrom)
		case '[', '{':
		default:
			continue
		}
		if parent := b.inner[i]; parent >= 0 {
			b.after[i] = max(b.after[i], b.after[parent])
		}
	}
}

// formHandsOnAfter returns the offset after which the form at open hands on what it
// holds: -1 for all of it, MaxInt32 for nothing.
func (b *besideView) formHandsOnAfter(open int, blankFrom []int32) int32 {
	headAt := b.skipBlanks(open+1, " \t")
	end := headAt
	for end < len(b.expr) && strings.IndexByte(" \t()[]{}", b.expr[end]) < 0 {
		b.steps++
		end++
	}
	head := b.expr[headAt:end]
	head = head[strings.LastIndexByte(head, '/')+1:]
	if head == "if" || head == "when" {
		// Everything after the condition.
		cond := b.skipBlanks(headAt+len(head), " \t")
		switch {
		case b.at(cond) != '(':
			return blankFrom[cond]
		case b.closing[cond] >= 0:
			return b.closing[cond]
		}
		return math.MaxInt32
	}
	if head == "or" || head == "do" || handingOnCalls[head] {
		return -1
	}
	return math.MaxInt32
}

// goBeside lists the variables whose own text goes into the value of exprs, for Go,
// whose extractor reads the syntax tree and carries no expression text. Sorted.
func goBeside(exprs []ast.Expr) []string {
	seen := map[string]bool{}
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		switch x := e.(type) {
		case *ast.Ident:
			seen[x.Name] = true
		case *ast.ParenExpr:
			walk(x.X)
		case *ast.StarExpr:
			walk(x.X)
		case *ast.UnaryExpr:
			if x.Op != token.NOT {
				walk(x.X)
			}
		case *ast.SelectorExpr:
			walk(x.X)
		case *ast.IndexExpr:
			walk(x.X)
		case *ast.SliceExpr:
			walk(x.X)
		case *ast.TypeAssertExpr:
			walk(x.X)
		case *ast.KeyValueExpr:
			walk(x.Value)
		case *ast.CompositeLit:
			for _, el := range x.Elts {
				walk(el)
			}
		case *ast.BinaryExpr:
			switch x.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ, token.LAND, token.LOR:
				return // a truth value
			}
			walk(x.X)
			walk(x.Y)
		case *ast.CallExpr:
			name, fun := "", x.Fun
			switch f := fun.(type) {
			case *ast.Ident:
				name = f.Name
			case *ast.SelectorExpr:
				name = f.Sel.Name
			case *ast.ArrayType:
				name = "string" // []byte(s), []rune(s)
			}
			if name != "string" && !handingOnCalls[name] {
				return
			}
			for _, a := range x.Args {
				walk(a)
			}
		}
	}
	for _, e := range exprs {
		walk(e)
	}
	names := slices.AppendSeq(make([]string, 0, len(seen)), maps.Keys(seen))
	slices.Sort(names)
	return names
}
