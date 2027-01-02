package sqltext

import (
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Queries of Go whose text is put together from parts that are fixed in the code, such as an
// optional clause (#1559). It is not enough that the parts are: what is judged has to be all that
// the database gets, so the text may not change between there and the call that runs it.

// goFixed is what is known of the outermost functions of a file.
type goFixed struct {
	parents map[ast.Node]ast.Node
	places  map[ast.Node]int             // of a value in the list of its assignment
	set     map[ast.Node]bool            // the names that an assignment sets
	idents  map[string][]*ast.Ident      // in order
	clauses map[ast.Node]map[string]bool // see fixedTexts, by function
	queries map[ast.Node]map[string]bool // the same of texts that hold clauses
	joined  map[goOwn]bool
	run     map[goOwn]bool
	given   map[string]bool   // the names anywhere in what a query gets
	closure map[ast.Node]bool // the returns of functions without a name
}

// anyOwn stands for every variable that only ever is a text of fixed parts. Many may share one text.
const anyOwn = "*"

// goOwn is a text, and the variable it may hold because it is set to it.
type goOwn struct {
	in  ast.Node
	own string
}

func (c *goConstants) fixedIn() *goFixed {
	if c.fixed == nil {
		c.fixed = &goFixed{parents: map[ast.Node]ast.Node{}, places: map[ast.Node]int{}, set: map[ast.Node]bool{}, idents: map[string][]*ast.Ident{}, clauses: map[ast.Node]map[string]bool{},
			queries: map[ast.Node]map[string]bool{}, joined: map[goOwn]bool{}, run: map[goOwn]bool{}, given: map[string]bool{}, closure: map[ast.Node]bool{}}
		stack, inside, closures := []ast.Node{nil}, []bool{false}, 0
		ast.Inspect(c.file, func(n ast.Node) bool {
			if n == nil {
				if _, ok := stack[len(stack)-1].(*ast.FuncLit); ok {
					closures--
				}
				stack, inside = stack[:len(stack)-1], inside[:len(inside)-1]
				return true
			}
			at, in := stack[len(stack)-1], inside[len(inside)-1]
			if call, ok := at.(*ast.CallExpr); ok && call.Fun != n && c.isQuery(call) {
				in = true
			}
			c.fixed.parents[n], stack, inside = at, append(stack, n), append(inside, in)
			switch n := n.(type) {
			case *ast.FuncLit:
				closures++
			case *ast.ReturnStmt:
				c.fixed.closure[n] = closures > 0
			case *ast.Ident:
				c.fixed.idents[n.Name] = append(c.fixed.idents[n.Name], n)
				if s, ok := at.(*ast.SelectorExpr); in && (!ok || s.Sel != n) {
					c.fixed.given[n.Name] = true
				}
			case *ast.AssignStmt:
				for i, e := range n.Rhs {
					c.fixed.places[e] = i
				}
				for _, e := range n.Lhs {
					c.fixed.set[e] = true
				}
			case *ast.ValueSpec:
				for i, e := range n.Values {
					c.fixed.places[e] = i
				}
				for _, id := range n.Names {
					c.fixed.set[id] = true
				}
			}
			return true
		})
	}
	return c.fixed
}

// fixedQuery reports a text of fixed parts that a query gets as it is, at once or by way of a variable.
func (c *goConstants) fixedQuery(e ast.Expr, fn ast.Node) bool {
	if fn == nil || !c.joinsFixed(e, "", fn) && !c.adds(e, fn) {
		return false
	}
	to, name := c.goes(e)
	return to == toQuery || to == toVariable && c.onlyRun(name, fn)
}

// adds reports what += makes, which has no place of its own in the file: see setIn.
func (c *goConstants) adds(e ast.Expr, fn ast.Node) bool {
	to, name := c.goes(e)
	return to == toVariable && c.joinsFixed(e, name, fn)
}

// joinsFixed reports a text made of nothing but texts of the code, constants, the variables that
// only ever are such texts, and own.
func (c *goConstants) joinsFixed(e ast.Expr, own string, fn ast.Node) (yes bool) {
	f := c.fixedIn()
	key := goOwn{e, own}
	if known, ok := f.joined[key]; ok {
		return known
	}
	defer func() { f.joined[key] = yes }()
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return c.joinsFixed(x.X, own, fn)
	case *ast.BinaryExpr:
		return joins(x) && c.joinsFixed(x.X, own, fn) && c.joinsFixed(x.Y, own, fn)
	case *ast.CallExpr:
		if repeats(x) {
			return c.repeatsLiteral(x)
		}
		s, ok := x.Fun.(*ast.SelectorExpr)
		if !ok || s.Sel.Name != "Sprintf" {
			return false
		}
		// The package, not a variable: a method may put in what it knows itself.
		pkg, ok := s.X.(*ast.Ident)
		return ok && pkg.Name == "fmt" && pkg.Obj == nil && slices.ContainsFunc(c.file.Imports, realFmt) && !slices.ContainsFunc(x.Args, func(a ast.Expr) bool { return !c.joinsFixed(a, own, fn) })
	case *ast.Ident:
		if _, ok := f.clauses[fn]; !ok {
			f.clauses[fn] = fixedTexts(fn, literal, c.fixedResult)
		}
		return x.Name == own || own == anyOwn && f.queries[fn][x.Name] && !c.isGlobal(x.Name) || c.constant(x, fn) || f.clauses[fn][x.Name] && !c.isGlobal(x.Name)
	}
	return false
}

// realFmt reports the import of fmt: no other package can have that name in the file then.
func realFmt(i *ast.ImportSpec) bool { return realImport(i, "fmt") }

func realImport(i *ast.ImportSpec, name string) bool {
	return strings.Trim(i.Path.Value, "\"`") == name && (i.Name == nil || i.Name.Name == name)
}

// repeatName is how a finding names a list of placeholders: strings.Repeat(", ?", n-1).
const repeatName = "strings.Repeat"

// repeats reports a call that is written strings.Repeat(text, n).
func repeats(call *ast.CallExpr) bool {
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "Repeat" || len(call.Args) != 2 {
		return false
	}
	pkg, ok := s.X.(*ast.Ident)
	return ok && pkg.Name == "strings"
}

// repeatsLiteral reports such a call of the real package whose text is written out: whatever the
// number is, it gives nothing but that text.
func (c *goConstants) repeatsLiteral(call *ast.CallExpr) bool {
	// Without a scope the parser did not tell the package from a variable of that name.
	return c.file.Scope != nil && call.Fun.(*ast.SelectorExpr).X.(*ast.Ident).Obj == nil && isText(call.Args[0]) &&
		slices.ContainsFunc(c.file.Imports, func(i *ast.ImportSpec) bool { return realImport(i, "strings") })
}

// isText reports a string that is written out.
func isText(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

// textList reports a list written out where a loop goes over it, of nothing but strings that are.
func textList(e ast.Expr) bool {
	list, ok := e.(*ast.CompositeLit)
	if !ok || len(list.Elts) == 0 || slices.ContainsFunc(list.Elts, func(e ast.Expr) bool { return !isText(e) }) {
		return false
	}
	typ, ok := list.Type.(*ast.ArrayType)
	if !ok {
		return false
	}
	elem, ok := typ.Elt.(*ast.Ident)
	return ok && elem.Name == "string" && elem.Obj == nil
}

// isGlobal reports a variable of the package: the function may have one of the same name.
func (c *goConstants) isGlobal(name string) bool {
	constant, ok := c.pkg[name]
	return ok && !constant
}

// goTo is where a text goes.
type goTo int

const (
	toUnknown goTo = iota
	toQuery
	toVariable
	toNothing // it is compared or logged
)

// queryCall runs its text and gives none of it back; logCall doesn't either.
var (
	goQueryCall = regexp.MustCompile(`^(?:Query|QueryRow|Exec|Prepare)(?:Context)?$`)
	goLogCall   = regexp.MustCompile(`(?i)^(?:log|print|debug|info|warn|error|trace)(?:f|ln|context)?$`)
)

// goes returns where the text e goes, and the name of the variable.
func (c *goConstants) goes(e ast.Expr) (to goTo, name string) {
	f := c.fixedIn()
	at, ok := f.parents[e]
	if b, is := e.(*ast.BinaryExpr); is && !ok { // made for q += e
		if id, is := ast.Unparen(b.X).(*ast.Ident); is {
			return toVariable, id.Name
		}
	}
	var whole ast.Node = e
	for back := 0; back < 100; back++ {
		if _, ok := at.(*ast.ParenExpr); !ok {
			break
		}
		whole, at = at, f.parents[at]
	}
	switch at := at.(type) {
	case *ast.CallExpr:
		_, dropped := f.parents[at].(*ast.ExprStmt)
		if c.isQuery(at) && c.isDropped(at) {
			return toQuery, ""
		} else if dropped && goLogCall.MatchString(calledName(at)) {
			return toNothing, ""
		}
	case *ast.BinaryExpr:
		if at.Op == token.EQL || at.Op == token.NEQ {
			return toNothing, ""
		}
	case *ast.AssignStmt:
		if i, ok := f.places[whole]; ok && len(at.Lhs) == len(at.Rhs) {
			if id, ok := at.Lhs[i].(*ast.Ident); ok {
				return toVariable, id.Name
			}
		}
	case *ast.ValueSpec:
		if i, ok := f.places[whole]; ok && len(at.Names) == len(at.Values) {
			return toVariable, at.Names[i].Name
		}
	}
	return toUnknown, ""
}

// isQuery reports the call of a method that runs a query, as far as its name says.
func (c *goConstants) isQuery(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	_, method := call.Fun.(*ast.SelectorExpr)
	return method && goQueryCall.MatchString(calledName(call))
}

// isDropped reports a query whose result goes to a place that is known to make no text of it: nothing
// takes it, it is returned or tested, or it is all that variables are set to which no query gets.
// Anywhere else the method may have made a text and run none, whatever its name.
func (c *goConstants) isDropped(call *ast.CallExpr) bool {
	f := c.fixedIn()
	var value ast.Node = call
	at := f.parents[value]
	for back := 0; back < 100; back++ {
		if _, paren := at.(*ast.ParenExpr); !paren {
			break
		}
		value, at = at, f.parents[at]
	}
	switch at := at.(type) {
	case *ast.ExprStmt, *ast.DeferStmt, *ast.IfStmt, *ast.ForStmt:
		return true
	case *ast.ReturnStmt:
		return !f.closure[at]
	case *ast.BinaryExpr:
		return goCompares[at.Op]
	case *ast.UnaryExpr:
		return at.Op == token.NOT
	case *ast.AssignStmt:
		set := at.Lhs
		if len(set) == len(at.Rhs) {
			set = set[f.places[value]:][:1]
		}
		return (at.Tok == token.ASSIGN || at.Tok == token.DEFINE) && !slices.ContainsFunc(set, func(e ast.Expr) bool {
			id, ok := e.(*ast.Ident)
			return !ok || f.given[id.Name]
		})
	case *ast.ValueSpec:
		set := at.Names
		if len(set) == len(at.Values) {
			set = set[f.places[value]:][:1]
		}
		return !slices.ContainsFunc(set, func(id *ast.Ident) bool { return f.given[id.Name] })
	}
	return false
}

var goCompares = map[token.Token]bool{token.EQL: true, token.NEQ: true, token.LSS: true, token.LEQ: true, token.GTR: true, token.GEQ: true}

// onlyRun reports a variable that only ever is a text of fixed parts, and that nothing but queries
// get: not a function that may give it back with something added, a list, or another variable.
func (c *goConstants) onlyRun(name string, fn ast.Node) (yes bool) {
	f := c.fixedIn()
	key := goOwn{fn, name}
	if known, ok := f.run[key]; ok {
		return known
	}
	defer func() { f.run[key] = yes }()
	if _, ok := f.queries[fn]; !ok {
		f.queries[fn] = fixedTexts(fn, func(e ast.Expr, own string) bool { return e != nil && c.joinsFixed(e, own, fn) }, c.fixedResult)
	}
	if !f.queries[fn][name] || c.isGlobal(name) {
		return false
	}
	all := f.idents[name]
	from, _ := slices.BinarySearchFunc(all, fn.Pos(), func(id *ast.Ident, at token.Pos) int { return int(id.Pos() - at) })
	for _, id := range all[from:] {
		if id.Pos() >= fn.End() {
			break
		}
		if c.isSet(id) {
			continue
		}
		whole, back := ast.Expr(id), 0
		for ; back < 100; back++ {
			up, ok := f.parents[whole].(ast.Expr)
			if _, paren := up.(*ast.ParenExpr); !ok || !paren && !joins(up) {
				break
			}
			whole = up
		}
		if to, set := c.goes(whole); back == 100 || !c.joinsFixed(whole, anyOwn, fn) || to == toUnknown || to == toVariable && set != name {
			return false
		}
	}
	return true
}

// isSet reports a name on the left of an assignment or in a declaration.
func (c *goConstants) isSet(id *ast.Ident) bool { return c.fixedIn().set[id] }

// fixedTexts returns the variables that a function declares and that only ever are text from
// the code, such as an optional clause (#1559). Every place that sets the name counts, in
// whatever block or order, and in doubt it is none: what a call gives, another variable, an
// address that is taken. result says which results of a call are such texts.
func fixedTexts(fn ast.Node, literal func(e ast.Expr, own string) bool, result func(call ast.Expr, at int) bool) map[string]bool {
	own, other := map[string]bool{}, map[string]bool{}
	note := func(e, value ast.Expr) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok {
			if !literal(value, id.Name) {
				other[id.Name] = true
			}
		}
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if n.Obj == nil {
				other[n.Name] = true // from another file, whatever the function calls so elsewhere
			}
		case *ast.Field:
			for _, id := range n.Names {
				note(id, nil)
			}
		case *ast.ValueSpec:
			typ, named := n.Type.(*ast.Ident)
			for i, id := range n.Names {
				own[id.Name] = true
				switch {
				case n.Type != nil && (!named || typ.Name != "string" || typ.Obj != nil), len(n.Values) > 0 && len(n.Values) != len(n.Names):
					note(id, nil)
				case len(n.Values) > 0:
					note(id, n.Values[i])
				default:
					note(id, empty)
				}
			}
		case *ast.AssignStmt:
			for i, e := range n.Lhs {
				if id, ok := e.(*ast.Ident); ok && n.Tok == token.DEFINE {
					own[id.Name] = true
				}
				plain := n.Tok == token.DEFINE || n.Tok == token.ASSIGN
				if len(n.Lhs) == len(n.Rhs) {
					if !plain || !result(n.Rhs[i], 0) {
						note(e, n.Rhs[i])
					}
				} else if !plain || len(n.Rhs) != 1 || !result(n.Rhs[0], i) {
					note(e, nil)
				}
			}
		case *ast.RangeStmt:
			note(n.Key, nil)
			if id, ok := n.Value.(*ast.Ident); ok && n.Tok == token.DEFINE && textList(n.X) {
				own[id.Name] = true
				break
			}
			note(n.Value, nil)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				note(n.X, nil)
			}
		}
		return true
	})
	maps.DeleteFunc(own, func(name string, _ bool) bool { return other[name] })
	return own
}

// literal reports a text that is written out, if need be behind or before what the variable own was.
func literal(e ast.Expr, own string) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return e.Name == own
	case *ast.BinaryExpr:
		return literal(e.X, own) && literal(e.Y, own)
	}
	return false
}
