package sqltext

import (
	"go/ast"
	"go/token"
	"slices"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// A list of placeholders from a function of the same file (#1559):
//
//	in, args := marks(ids)
//	db.Query(`SELECT id FROM orders WHERE id IN (`+in+`)`, args...)
//
// It is the code's own text if the function joins a list that only ever gets texts written out in
// it. Every place where the list stands has to be one that is known here; any other may put a
// value in, and the query is reported.

// maxSet is how many names one statement may set: each is looked for among all of them.
const maxSet = 50

// goList is a list of a function.
type goList struct {
	fn   *ast.FuncDecl
	name string
}

// goResults is what is known of the functions of a file.
type goResults struct {
	of      map[*ast.FuncDecl][]bool // which results are such texts; nil for none
	lists   map[goList]bool
	strings bool // the file imports the real strings
	dots    bool // and takes over the names of a package
}

func (c *goConstants) resultsIn() *goResults {
	if c.results == nil {
		c.results = &goResults{of: map[*ast.FuncDecl][]bool{}, lists: map[goList]bool{}}
		for _, i := range c.file.Imports {
			workcount.Add(workcount.UseScan, 1)
			c.results.strings = c.results.strings || realImport(i, "strings")
			c.results.dots = c.results.dots || i.Name != nil && i.Name.Name == "."
		}
	}
	return c.results
}

// fixedResult reports a call of a function of the file whose result at that place is such a text.
func (c *goConstants) fixedResult(e ast.Expr, at int) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Obj == nil || id.Obj.Kind != ast.Fun {
		return false
	}
	fn, ok := id.Obj.Decl.(*ast.FuncDecl)
	if !ok || fn.Body == nil {
		return false
	}
	results := c.resultsIn()
	texts, ok := results.of[fn]
	if !ok {
		texts = c.returnsLists(fn)
		results.of[fn] = texts
	}
	return at < len(texts) && texts[at]
}

// returnsLists says for each result of a function whether it only ever is such a text. All are
// looked at in one go: a function may give many.
func (c *goConstants) returnsLists(fn *ast.FuncDecl) []bool {
	if fn.Type.Results == nil {
		return nil
	}
	fields := fn.Type.Results.List
	texts := make([]bool, len(fields))
	for i, f := range fields {
		if len(f.Names) > 0 {
			return nil // one with a name may be set after the return
		}
		texts[i] = isString(f.Type) // another type may print something else than its text
	}
	returns, all := 0, true
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		workcount.Add(workcount.UseScan, 1)
		switch n := n.(type) {
		case *ast.FuncLit:
			all = false
		case *ast.ReturnStmt:
			returns++
			if all = all && len(n.Results) == len(fields); !all {
				return false
			}
			for i, e := range n.Results {
				texts[i] = texts[i] && (isText(e) || c.joinsList(e, fn))
			}
		}
		return all
	})
	if !all || returns == 0 {
		return nil
	}
	return texts
}

// joinsList reports strings.Join of a list of fn that only ever holds texts, with one between them.
func (c *goConstants) joinsList(e ast.Expr, fn *ast.FuncDecl) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || !c.isJoin(call) || !isText(call.Args[1]) {
		return false
	}
	id, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return false
	}
	lists, key := c.resultsIn().lists, goList{fn, id.Name}
	known, ok := lists[key]
	if !ok {
		known = c.holdsTexts(id.Name, fn)
		lists[key] = known
	}
	return known
}

// isJoin reports a call of the real strings.Join.
func (c *goConstants) isJoin(call *ast.CallExpr) bool {
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "Join" || len(call.Args) != 2 {
		return false
	}
	pkg, ok := s.X.(*ast.Ident)
	return ok && pkg.Name == "strings" && pkg.Obj == nil && c.resultsIn().strings
}

// holdsTexts reports a list that fn declares in its body, and that nothing but texts written out
// go into. One of the package, or a parameter, gets its elements elsewhere.
func (c *goConstants) holdsTexts(name string, fn *ast.FuncDecl) bool {
	all := c.fixedIn().idents[name]
	from, _ := slices.BinarySearchFunc(all, fn.Pos(), func(id *ast.Ident, at token.Pos) int { return int(id.Pos() - at) })
	made := false
	for _, id := range all[from:] {
		if id.Pos() >= fn.End() {
			break
		}
		workcount.Add(workcount.UseScan, 1)
		if id.Obj == nil || id.Obj.Pos() < fn.Body.Pos() || id.Obj.Pos() >= fn.Body.End() || !c.keepsTexts(id) {
			return false
		}
		made = made || c.isSet(id)
	}
	return made
}

// keepsTexts reports a place of a list that puts in nothing but texts and hands the list to nobody.
func (c *goConstants) keepsTexts(id *ast.Ident) bool {
	f := c.fixedIn()
	switch at := f.parents[id].(type) {
	case *ast.AssignStmt:
		value := c.givenTo(at, id)
		return value != nil && (c.makesTexts(value) || c.appends(value, id.Name))
	case *ast.ValueSpec:
		if len(at.Values) == 0 {
			return isTexts(at.Type)
		}
		if len(at.Names) != len(at.Values) || len(at.Names) > maxSet {
			return false
		}
		i := slices.Index(at.Names, id)
		return i >= 0 && c.makesTexts(at.Values[i])
	case *ast.IndexExpr:
		set, ok := f.parents[at].(*ast.AssignStmt)
		if !ok || at.X != id || set.Tok != token.ASSIGN {
			return false
		}
		value := c.givenTo(set, at)
		return value != nil && isText(value)
	case *ast.RangeStmt:
		return at.X == id
	case *ast.CallExpr:
		if c.isJoin(at) {
			return at.Args[0] == id
		}
		if c.isBuiltin(at.Fun, "len") {
			return true
		}
		// parts = append(parts, "?"): under another name the list could get anything.
		set, ok := f.parents[at].(*ast.AssignStmt)
		if !ok || len(set.Lhs) != len(set.Rhs) || !c.appends(at, id.Name) {
			return false
		}
		to, ok := set.Lhs[f.places[at]].(*ast.Ident)
		return ok && to.Name == id.Name
	}
	return false
}

// givenTo returns what an assignment gives to e on its left side; nil if that is no value of its own.
func (c *goConstants) givenTo(set *ast.AssignStmt, e ast.Expr) ast.Expr {
	if len(set.Lhs) != len(set.Rhs) || len(set.Lhs) > maxSet || set.Tok != token.ASSIGN && set.Tok != token.DEFINE {
		return nil
	}
	if i := slices.Index(set.Lhs, e); i >= 0 {
		return set.Rhs[i]
	}
	return nil
}

// makesTexts reports make([]string, n), or a list of texts that is written out.
func (c *goConstants) makesTexts(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.CallExpr:
		return c.isBuiltin(e.Fun, "make") && len(e.Args) > 0 && isTexts(e.Args[0])
	case *ast.CompositeLit:
		return isTexts(e.Type) && !slices.ContainsFunc(e.Elts, func(e ast.Expr) bool { return !isText(e) })
	}
	return false
}

// appends reports append(name, "?"), with nothing but texts added.
func (c *goConstants) appends(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || !c.isBuiltin(call.Fun, "append") || len(call.Args) == 0 {
		return false
	}
	to, ok := call.Args[0].(*ast.Ident)
	return ok && to.Name == name && !slices.ContainsFunc(call.Args[1:], func(e ast.Expr) bool { return !isText(e) })
}

// isBuiltin reports a function of the language, and not one of the package or of a package whose
// names the file takes over.
func (c *goConstants) isBuiltin(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name && id.Obj == nil && !c.isGlobal(name) && !c.resultsIn().dots
}

// isTexts reports the type []string.
func isTexts(e ast.Expr) bool {
	list, ok := e.(*ast.ArrayType)
	if !ok || list.Len != nil {
		return false
	}
	return isString(list.Elt)
}

// isString reports the type string of the language.
func isString(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "string" && id.Obj == nil
}
