package sqltext

import (
	"cmp"
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// Queries of Go read from its syntax (#1575, #1576), beside those that the lines alone show.

// maxWork bounds this reading of a file: the parts of the syntax it visits and the text it
// builds, in steps. Ordinary files stay far below; it is for those built to take long.
const maxWork = 20_000_000

// spend counts work, and reports whether there is some left.
func (c *goConstants) spend(steps int) bool {
	c.work += steps
	return c.work <= maxWork
}

// goQuery is a call that runs SQL text.
type goQuery struct {
	line  int    // of the method that gets the text
	lines [2]int // of the call
	arg   ast.Expr
	sets  []goSet // of the variable that arg is
}

// textsOf returns what the call can get.
func (c *goConstants) textsOf(q goQuery) []ast.Expr {
	if q.sets == nil {
		return []ast.Expr{q.arg}
	}
	return c.reaching(q.sets, q.arg.Pos())
}

// queriesBeside returns the queries that the lines alone didn't show; reported are the lines of those.
// It returns none, and false, if that is more than maxWork.
func (c *goConstants) queriesBeside(reported map[int]bool, found func(line int, vals []string) findings.Finding) (out []findings.Finding, all bool) {
	if c == nil {
		return nil, true
	}
	queries, done, known := c.queries(), map[ast.Expr]bool{}, slices.Sorted(maps.Keys(reported))
	shown := func(l [2]int) bool {
		i := sort.SearchInts(known, l[0])
		return i < len(known) && known[i] <= l[1]
	}
	for _, q := range queries {
		texts := c.textsOf(q)
		if shown(q.lines) || slices.ContainsFunc(texts, func(t ast.Expr) bool { return shown(c.reads[t].lines) }) {
			for _, t := range texts {
				done[t] = true
			}
		}
	}
	quoted := c.quotedIn().whole
	for _, q := range queries {
		if texts := c.textsOf(q); len(texts) == 1 && quoted[ast.Unparen(texts[0])] {
			continue
		}
		var names []string
		wraps, open := false, false
		for _, t := range c.textsOf(q) {
			r := c.reads[t]
			open = open || r.open
			if !done[t] {
				done[t], names, wraps = true, append(names, r.names...), wraps || r.wraps
			}
		}
		if id, ok := q.arg.(*ast.Ident); ok && wraps && open {
			names = append(names, id.Name)
		}
		if len(names) == 0 {
			continue // one finding for a text, however often it runs
		}
		f := found(q.line, names)
		what, _, _ := strings.Cut(f.Message, ": ")
		f.Message = what + ": nox doesn't check where this part comes from, and SQL in it would change the statement; bind a value as a parameter, and take a name from a fixed list (CWE-89)"
		f.Severity, f.Confidence = findings.SeverityMedium, findings.ConfidenceMedium
		out = append(out, f)
	}
	if !c.spend(0) {
		return nil, false
	}
	return out, true
}

func (c *goConstants) queries() (out []goQuery) {
	var fn ast.Node // the outermost function
	ast.Inspect(c.file, func(n ast.Node) bool {
		if !c.spend(1) {
			return false
		}
		switch n := n.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			if fn == nil || n.Pos() >= fn.End() {
				fn = n
			}
		case *ast.CallExpr:
			if fn == nil || n.Lparen >= fn.End() || !sink.MatchString("."+calledName(n)+"(") {
				break
			}
			for call, back := n, 0; call != nil && back < 10; back++ { // and what it is a method of: Exec after RawQuery
				for _, arg := range call.Args {
					if q, ok := c.query(arg, call, n, fn); ok {
						out = append(out, q)
						return true // what follows the text is bound to it
					}
				}
				s, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					break
				}
				call, _ = s.X.(*ast.CallExpr)
			}
		}
		return true
	})
	return out
}

func (c *goConstants) lineOf(at token.Pos) int { return c.fset.PositionFor(at, false).Line }

type goQueryText struct {
	isSQL bool
	names []string // the values that are a reason for a finding
	wraps bool     // it is put around what the variable held before
	open  bool     // it is nothing but a value
	lines [2]int
}

func (c *goConstants) query(arg ast.Expr, call, run *ast.CallExpr, fn ast.Node) (q goQuery, ok bool) {
	q = goQuery{line: c.lineOf(call.Lparen), arg: arg}
	q.lines = [2]int{q.line, c.lineOf(run.Rparen)}
	variable := ""
	if id, is := arg.(*ast.Ident); is {
		variable, q.sets = id.Name, c.setIn(fn)[id.Name]
	}
	for _, t := range c.textsOf(q) {
		r, known := c.reads[t]
		if !known { // however often it runs
			r = c.read(t, variable, fn)
			c.reads[t] = r
		}
		ok = ok || r.isSQL
	}
	return q, ok
}

// read takes the text of a query apart. variable is what the text is kept in.
func (c *goConstants) read(t ast.Expr, variable string, fn ast.Node) goQueryText {
	pieces := c.pieces(nil, t, fn)
	text := textOf(pieces)
	c.spend(10 * len(text)) // it is searched as well
	r := goQueryText{isSQL: c.spend(0) && sqlText.MatchString(text), lines: [2]int{c.lineOf(t.Pos()), c.lineOf(t.End())}}
	first := true
	for _, p := range pieces {
		leads := first
		first = first && p.value == nil && p.text == ""
		if p.value == nil || !c.spend(1) || c.constant(p.value, fn) {
			continue
		}
		name, _ := c.spelled(p.value)
		name = cmp.Or(name, "a value")
		root, field, _ := strings.Cut(name, ".")
		sets := c.setIn(fn)[root]
		given := fragment.MatchString(field) && c.spend(len(sets)) && slices.ContainsFunc(sets, func(s goSet) bool { return s.value == parameter })
		joined := p.verb == 0 || p.verb == 's' || p.verb == 'v' || p.verb == 'd' && r.isSQL
		switch {
		case len(pieces) == 1:
			r.open = true
		case name == variable:
			r.wraps = r.wraps || !leads
		case joined && (spliced(name) || given):
			r.names = append(r.names, name)
		}
	}
	if (len(r.names) > 0 || r.open || r.wraps) && c.fixedQuery(t, fn) {
		r.names, r.open, r.wraps = nil, false, false
	}
	return r
}

// goSet is one place that sets a variable.
type goSet struct {
	value ast.Expr
	at    token.Pos // where that is done
	block ast.Node  // the innermost one around it
	scope ast.Node  // the one the variable belongs to
	whole bool      // nothing is left of what it was
}

var parameter, unknown, empty = &ast.BadExpr{}, &ast.BadExpr{From: 1}, &ast.BasicLit{Kind: token.STRING, Value: `""`}

// setIn returns what sets each variable of a function and of those within it, in order.
func (c *goConstants) setIn(fn ast.Node) map[string][]goSet {
	if out, ok := c.sets[fn]; ok {
		return out
	}
	out := map[string][]goSet{}
	c.sets[fn] = out
	blocks, stack := []ast.Node{fn}, []ast.Node{}
	scopes := map[string][]ast.Node{} // of the variables of a name, those open right now
	add := func(e, value ast.Expr, at token.Pos, define, whole bool) {
		id, ok := ast.Unparen(e).(*ast.Ident)
		if !ok {
			return
		}
		block, in := blocks[len(blocks)-1], scopes[id.Name]
		for len(in) > 0 && id.Pos() >= in[len(in)-1].End() {
			in = in[:len(in)-1]
		}
		if define {
			in = append(in, block)
		}
		scopes[id.Name] = in
		s := goSet{value, at, block, fn, whole}
		if len(in) > 0 {
			s.scope = in[len(in)-1]
		}
		out[id.Name] = append(out[id.Name], s)
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		if !c.spend(1) {
			return false
		}
		if n == nil {
			if len(blocks) > 1 && stack[len(stack)-1] == blocks[len(blocks)-1] {
				blocks = blocks[:len(blocks)-1]
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch n.(type) { // each has names of its own
		case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt:
			blocks = append(blocks, n)
		}
		switch n := n.(type) {
		case *ast.FuncType:
			blocks = append(blocks, stack[len(stack)-2]) // the function they belong to
			for _, l := range []*ast.FieldList{n.Params, n.Results} {
				for i := 0; l != nil && i < len(l.List); i++ {
					for _, id := range l.List[i].Names {
						value := ast.Expr(empty)
						if l == n.Params {
							value = parameter
						}
						add(id, value, id.Pos(), true, true)
					}
				}
			}
			blocks = blocks[:len(blocks)-1]
		case *ast.ValueSpec:
			for i, id := range n.Names {
				value := ast.Expr(empty)
				if len(n.Values) > 0 {
					value = n.Values[min(i, len(n.Values)-1)]
				}
				add(id, value, n.End(), true, true)
			}
		case *ast.AssignStmt:
			var names map[string]bool
			all := false
			for i, lhs := range n.Lhs {
				if i < len(n.Rhs) {
					names, all = c.mentioned(n.Rhs[i])
				}
				value := n.Rhs[min(i, len(n.Rhs)-1)] // or what a call returns, whichever of them
				if n.Tok == token.ADD_ASSIGN {
					value = &ast.BinaryExpr{X: lhs, Op: token.ADD, Y: value}
				}
				name := ""
				if id, ok := ast.Unparen(lhs).(*ast.Ident); ok {
					name = id.Name
				}
				add(lhs, value, n.End(), n.Tok == token.DEFINE, n.Tok != token.ADD_ASSIGN && all && !names[name])
			}
		case *ast.RangeStmt:
			add(n.Key, unknown, n.X.End(), n.Tok == token.DEFINE, true)
			add(n.Value, unknown, n.X.End(), n.Tok == token.DEFINE, true)
		}
		return true
	})
	for _, s := range out {
		sort.SliceStable(s, func(i, j int) bool { return s[i].at < s[j].at })
	}
	return out
}

// reaching returns what a variable can hold at a place, back to where it was set for certain.
func (c *goConstants) reaching(sets []goSet, at token.Pos) (out []ast.Expr) {
	last := sort.Search(len(sets), func(i int) bool { return sets[i].at >= at }) - 1
	for i := last; i >= 0 && c.spend(1); i-- {
		s := sets[i]
		if at >= s.scope.End() {
			continue // another variable
		}
		out = append(out, s.value)
		if at < s.block.End() && s.whole {
			break
		}
	}
	return out
}

// mentioned returns the names in e, and whether that is all: it doesn't look into functions.
func (c *goConstants) mentioned(e ast.Expr) (names map[string]bool, all bool) {
	names, all = map[string]bool{}, true
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			names[n.Name] = true
		case *ast.FuncLit:
			all = false
			return false
		}
		return c.spend(1)
	})
	return names, all
}

// spelled is the name of a value up to its first bracket, and whether that is all of it.
func (c *goConstants) spelled(e ast.Expr) (name string, whole bool) {
	whole = true
	var parts []string
	for c.spend(1) {
		switch x := e.(type) {
		case *ast.Ident:
			c.spend(10 * len(x.Name)) // it is copied, kept and searched
			parts = append(parts, x.Name)
			slices.Reverse(parts)
			return strings.Join(parts, "."), whole
		case *ast.SelectorExpr:
			c.spend(10 * len(x.Sel.Name))
			parts, e = append(parts, x.Sel.Name), x.X
		case *ast.CallExpr:
			parts, whole, e = nil, false, x.Fun
		case *ast.IndexExpr:
			parts, whole, e = nil, false, x.X
		default:
			return "", false
		}
	}
	return "", false
}

func calledName(call *ast.CallExpr) string {
	fun := call.Fun
	if i, ok := fun.(*ast.IndexExpr); ok { // of a type: Query[order]
		fun = i.X
	}
	switch x := fun.(type) {
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.Ident:
		return x.Name
	}
	return ""
}

type goPiece struct {
	text  string // %s for a value
	value ast.Expr
	verb  byte // of the format that puts the value in; 0 for a +
}

func textOf(pieces []goPiece) string {
	var b strings.Builder
	for _, p := range pieces {
		b.WriteString(p.text)
	}
	return b.String()
}

var goVerb = regexp.MustCompile(`%[-+# 0-9.]*(?:\[(\d+)\])?([a-zA-Z%*])`)

// pieces takes a text apart, and adds its parts to out.
func (c *goConstants) pieces(out []goPiece, e ast.Expr, fn ast.Node) []goPiece {
	start := len(out)
	whole := func() []goPiece { return append(out[:start], goPiece{text: "%s", value: e}) }
	if !c.spend(20) { // it takes memory
		return whole()
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return c.pieces(out, x.X, fn)
	case *ast.BasicLit:
		if s, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING && c.spend(len(s)) {
			return append(out, goPiece{text: s})
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return c.pieces(c.pieces(out, x.X, fn), x.Y, fn)
		}
	case *ast.CallExpr:
		if s, ok := x.Fun.(*ast.SelectorExpr); !ok || s.Sel.Name != "Sprintf" || len(x.Args) == 0 {
			return whole()
		}
		if name, _ := c.spelled(x.Fun); name != "fmt.Sprintf" {
			return whole()
		}
		format, used := c.pieces(nil, x.Args[0], fn), 1
		for i, p := range format {
			if p.value != nil && !c.constant(p.value, fn) {
				return whole()
			} else if p.value != nil {
				format[i].text = "x" // a constant; if it takes arguments, not all are used
			}
		}
		text, from, next := textOf(format), 0, 1
		if !c.spend(10 * len(text)) {
			return whole()
		}
		for _, m := range goVerb.FindAllStringSubmatchIndex(text, -1) {
			out = append(out, goPiece{text: text[from:m[0]]})
			from = m[1]
			if text[m[4]] == '%' {
				out = append(out, goPiece{text: "%"})
				continue
			}
			if m[2] >= 0 {
				next, _ = strconv.Atoi(text[m[2]:m[3]])
			}
			if next < 1 || next >= len(x.Args) || text[m[4]] == '*' {
				return whole()
			}
			before := len(out)
			out = c.pieces(out, x.Args[next], fn)
			c.spend(len(out) - before)
			for i := range out[before:] {
				out[before+i].verb = max(out[before+i].verb, text[m[4]])
			}
			next++
			used = max(used, next)
		}
		if used < len(x.Args) {
			return whole()
		}
		return append(out, goPiece{text: text[from:]})
	}
	return whole()
}
