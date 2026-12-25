package engine

import (
	"go/ast"
	"go/token"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// A summary hands a parameter to the callers of a function only as itself, or built
// from it by copying and string operations. Beside a call that does something else
// -- `o.tool() + " " + to` -- the value is still itself; only inside one, as in
// `o.find(to)`, it is not (#1445).

// besideLimit is the length of an expression up to which it is read; the brackets
// around every mention are followed, and generated code has very long ones.
const besideLimit = 4000

// standsBeside reports whether the text of name goes into the value st assigns,
// outside every call that does not hand its argument on. False when the extractor
// carries nothing to tell it from.
func standsBeside(lang string, st *taint.Statement, name string) bool {
	if len(st.Expr) > besideLimit {
		return false
	}
	if st.Beside != nil {
		return slices.Contains(st.Beside, name)
	}
	if lang == "clojure" {
		return besideInForm(st.Expr, name)
	}
	return besideInExpr(st.Expr, name)
}

// besideInExpr is standsBeside over the code view of an infix expression.
func besideInExpr(expr, name string) bool {
	for i := 0; i+len(name) <= len(expr); i++ {
		if wordAt(expr, name, i) && ownValue(expr, i, i+len(name)) && carriedOut(expr, i) {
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

// ownValue reports whether the operand that starts with the name at expr[start:end]
// gives its text: not a property of something else, not the target of a comparison or
// a condition, not asked something by a method.
func ownValue(expr string, start, end int) bool {
	before := strings.TrimRight(expr[:start], " \t")
	if strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "..") || strings.HasSuffix(before, "->") || strings.HasSuffix(before, "::") {
		return false
	}
	if strings.HasSuffix(before, ":") && len(before) == start && (start < 2 || !isIdentPart(expr[start-2])) {
		return false // :name, a symbol or a keyword
	}
	end, ok := operandEnd(expr, end)
	if !ok {
		return false
	}
	return !comparedBefore(before) && !comparedAfter(expr[end:]) && textHandsOn(expr, end)
}

func skipBlanks(expr string, i int) int {
	for i < len(expr) && (expr[i] == ' ' || expr[i] == '\t' || expr[i] == '\n' || expr[i] == '\r') {
		i++
	}
	return i
}

// textHandsOn reports whether what is done to the text around a place is one of the
// handing-on methods. A literal is blank in the code view, so the rest of the text
// after the place at end is blanks and further places: `"v{a} of {b}".split()`.
func textHandsOn(expr string, end int) bool {
	for {
		next := skipBlanks(expr, end)
		if next == end || next == len(expr) {
			return true
		}
		switch {
		case expr[next] == '.':
			_, ok := operandEnd(expr, end)
			return ok
		case expr[next] == '{' || strings.ContainsRune("$#\\", rune(expr[next])) && next+1 < len(expr) && strings.ContainsRune("{(", rune(expr[next+1])):
			closing := closingBracket(expr, next+strings.IndexAny(expr[next:], "{("))
			if closing < 0 {
				return true
			}
			end = closing + 1
		case isIdentStart(expr[next]) && !operatorWord(expr[next:]):
			for end = next; end < len(expr) && isIdentPart(expr[end]); end++ {
				continue
			}
		default:
			return true
		}
	}
}

func operatorWord(s string) bool {
	word := firstWord(s)
	return comparingWords[word] || conditionWords[word] || valueWords[word]
}

func firstWord(s string) string {
	for i := 0; i < len(s); i++ {
		if !isIdentPart(s[i]) {
			return s[:i]
		}
	}
	return s
}

// operandEnd follows properties, indexes and handing-on methods from end.
func operandEnd(expr string, end int) (int, bool) {
	for {
		if next := skipBlanks(expr, end); next > end && next+1 < len(expr) && expr[next] == '.' && isIdentPart(expr[next+1]) {
			end = next // the literal's quote, or a chain over lines
		}
		rest := expr[end:]
		if strings.HasPrefix(rest, "(") {
			return end, false // the name is called
		}
		if strings.HasPrefix(rest, "[") {
			closing := closingBracket(expr, end)
			if closing < 0 {
				return end, false
			}
			end = closing + 1
			continue
		}
		dot := 0
		for _, op := range []string{"?.", "!!.", "!.", "->", "."} {
			if strings.HasPrefix(rest, op) && !strings.HasPrefix(rest, "..") {
				dot = len(op)
				break
			}
		}
		if dot == 0 || end+dot >= len(expr) || !isIdentPart(expr[end+dot]) {
			return end, true
		}
		member := end + dot
		for end = member; end < len(expr) && isIdentPart(expr[end]); end++ {
			continue
		}
		if end < len(expr) && expr[end] == '(' {
			if !handingOnCalls[expr[member:end]] {
				return end, false
			}
			closing := closingBracket(expr, end)
			if closing < 0 {
				return end, false
			}
			end = closing + 1
		}
	}
}

// closingBracket returns the offset of the bracket that closes the one at open, or -1.
func closingBracket(expr string, open int) int {
	depth := 0
	for i := open; i < len(expr); i++ {
		switch expr[i] {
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

var comparingWords = map[string]bool{
	"is": true, "in": true, "eq": true, "ne": true, "lt": true, "gt": true, "le": true, "ge": true,
	"instanceof": true, "as?": true, "matches": true, "isnot": true,
}

// conditionWords open a condition without a bracket around it.
var conditionWords = map[string]bool{
	"if": true, "elif": true, "unless": true, "while": true, "until": true, "when": true, "match": true, "switch": true, "not": true,
}

func comparedBefore(before string) bool {
	for _, op := range []string{"==", "!=", "<=", ">=", "=~", "!~"} {
		if strings.HasSuffix(before, op) {
			return true
		}
	}
	if n := len(before); n > 0 && (before[n-1] == '!' || before[n-1] == '<' && !strings.HasSuffix(before, "<<") ||
		before[n-1] == '>' && !strings.HasSuffix(before, "<>") && !strings.HasSuffix(before, "=>")) {
		return true
	}
	word := lastWord(before)
	return comparingWords[word] || conditionWords[word]
}

func comparedAfter(after string) bool {
	after = strings.TrimLeft(after, " \t")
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
	word := firstWord(after)
	return comparingWords[word] || word == "and" || word == "not"
}

func lastWord(s string) string {
	i := len(s)
	for i > 0 && isIdentPart(s[i-1]) {
		i--
	}
	return s[i:]
}

// carriedOut reports whether every bracket around expr[at] hands on what it holds.
func carriedOut(expr string, at int) bool {
	depth := 0
	for k := at - 1; k >= 0; k-- {
		switch expr[k] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth > 0 {
				depth--
				continue
			}
			if !bracketHandsOn(expr, k) {
				return false
			}
			if closing := closingBracket(expr, k); closing >= 0 {
				if end, ok := operandEnd(expr, closing+1); !ok || expr[k] == '{' && !textHandsOn(expr, end) {
					return false
				}
			}
		}
	}
	return true
}

// valueWords may stand before a bracket that groups, not calls.
var valueWords = map[string]bool{
	"return": true, "and": true, "or": true, "else": true, "then": true, "do": true, "yield": true, "await": true, "try": true, "new": true,
}

func bracketHandsOn(expr string, open int) bool {
	before := strings.TrimRight(expr[:open], " \t")
	adjacent := before != "" && len(before) == open
	word := lastWord(before)
	switch expr[open] {
	case '(':
		if word != "" {
			return handingOnCalls[word] || valueWords[word]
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
		return !adjacent && choiceHeader(before)
	}
	return !strings.HasSuffix(before, "=>") && !strings.HasSuffix(before, "->") && !strings.HasSuffix(before, "]")
}

// choiceHeader reports whether before ends in the head of an if or a match, whose
// block gives the value: `if ok {`, not `list.map {`.
func choiceHeader(before string) bool {
	depth := 0
	start := 0
scan:
	for i := len(before) - 1; i >= 0; i-- {
		switch before[i] {
		case ')', ']':
			depth++
		case '(', '[':
			if depth == 0 {
				start = i + 1
				break scan
			}
			depth--
		case '{', '}', ';', ',':
			if depth == 0 {
				start = i + 1
				break scan
			}
		}
	}
	for _, w := range strings.Fields(before[start:]) {
		if i := strings.IndexByte(w, '('); i >= 0 {
			w = w[:i]
		}
		if w == "if" || w == "match" || w == "when" || w == "switch" || w == "unless" {
			return true
		}
	}
	return false
}

// besideInForm is standsBeside for Clojure, where a call names its function first.
func besideInForm(form, name string) bool {
	for i := 0; i+len(name) <= len(form); i++ {
		if !wordAt(form, name, i) || i > 0 && strings.ContainsRune(":-./?!*", rune(form[i-1])) ||
			i+len(name) < len(form) && strings.ContainsRune("-./?!*", rune(form[i+len(name)])) {
			continue
		}
		depth, ok := 0, true
		for k := i - 1; k >= 0 && ok; k-- {
			switch form[k] {
			case ')', ']', '}':
				depth++
			case '(', '[', '{':
				if depth > 0 {
					depth--
					continue
				}
				if form[k] == '(' {
					ok = formHandsOn(form, k, i)
				}
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func formHandsOn(form string, open, at int) bool {
	head := strings.TrimLeft(form[open+1:], " \t")
	headAt := len(form) - len(head)
	if headAt == at {
		return false // the name is what is called
	}
	if i := strings.IndexAny(head, " \t()[]{}"); i >= 0 {
		head = head[:i]
	}
	if i := strings.LastIndexByte(head, '/'); i >= 0 {
		head = head[i+1:]
	}
	if head == "if" || head == "when" {
		// Everything after the condition.
		rest := strings.TrimLeft(form[headAt+len(head):], " \t")
		cond := len(form) - len(rest)
		end := cond
		if strings.HasPrefix(rest, "(") {
			end = closingBracket(form, cond)
		} else {
			end += strings.IndexAny(rest+" ", " \t")
		}
		return end >= cond && at > end
	}
	return head == "or" || head == "do" || handingOnCalls[head]
}

// goBeside lists the variables whose own text goes into the value of exprs, for Go,
// whose extractor reads the syntax tree and carries no expression text.
func goBeside(exprs []ast.Expr) []string {
	names := []string{}
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		switch x := e.(type) {
		case *ast.Ident:
			if !slices.Contains(names, x.Name) {
				names = append(names, x.Name)
			}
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
	return names
}
