package sqltext

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/srcfile"
)

// Go says which names are constants, and the parser says which one a name means. SQL put
// together from constants only is a constant (#1467).

// goNames are the names one package, or one function, declares: true for a constant, and
// false once anything else has the name too.
type goNames map[string]bool

func (n goNames) add(name string, constant bool) {
	before, known := n[name]
	n[name] = constant && (!known || before)
}

// addDecl adds what a const or var declaration names.
func (n goNames) addDecl(d *ast.GenDecl) {
	for _, s := range d.Specs {
		if s, ok := s.(*ast.ValueSpec); ok {
			for _, id := range s.Names {
				n.add(id.Name, d.Tok == token.CONST)
			}
		}
	}
}

// addFile adds the names a file declares at package level.
func (n goNames) addFile(f *ast.File) {
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			n.addDecl(d)
		case *ast.FuncDecl: // these may stand for the language's own
			if name := d.Name.Name; d.Recv == nil && (name == "append" || name == "make" || name == "len") {
				n.add(name, false)
			}
		}
	}
}

// inFunction returns every name a function declares, in whatever block: a name that is a
// variable anywhere in it is not trusted to be the constant elsewhere. fn is a declaration
// or a function value.
func inFunction(fn ast.Node) goNames {
	n := goNames{}
	ast.Inspect(fn, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.GenDecl:
			n.addDecl(node)
		case *ast.Field:
			for _, id := range node.Names {
				n.add(id.Name, false)
			}
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				for _, lhs := range node.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						n.add(id.Name, false)
					}
				}
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{node.Key, node.Value} {
				if id, ok := e.(*ast.Ident); ok {
					n.add(id.Name, false)
				}
			}
		}
		return true
	})
	return n
}

// goText is a name joined to other text: the outermost expression around it that joins,
// and the outermost function it stands in, a declaration or a value at package level.
type goText struct {
	line  int
	whole ast.Expr
	fn    ast.Node
}

// goConstants answers for one Go file which joined texts are constant.
type goConstants struct {
	pkg     goNames
	texts   map[string][]goText // by name, in the order of the file
	inFunc  map[ast.Node]goNames
	fixed   *goFixed
	quoted  *goQuoted
	beside  func() map[string]bool // the quoting helpers of the package's other files; may be nil
	results *goResults             // see goresult.go
	known   map[ast.Expr]bool

	file  *ast.File // these are for goquery.go
	fset  *token.FileSet
	sets  map[ast.Node]map[string][]goSet
	reads map[ast.Expr]goQueryText
	work  int // steps so far, see maxWork

	resolved bool // the parser told names apart from packages
}

// newGoConstants reads a file. others are the package's other files; nil when the file
// does not parse.
func newGoConstants(content []byte, others func(pkg string) goNames) *goConstants {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", content, 0) // fixedTexts asks what a name belongs to
	resolved := err == nil
	if err != nil { // it may only be nested too deep for that
		f, err = parser.ParseFile(fset, "", content, parser.SkipObjectResolution)
	}
	if err != nil {
		return nil
	}
	c := &goConstants{pkg: goNames{}, texts: map[string][]goText{}, inFunc: map[ast.Node]goNames{}, known: map[ast.Expr]bool{},
		file: f, fset: fset, resolved: resolved, sets: map[ast.Node]map[string][]goSet{}, reads: map[ast.Expr]goQueryText{}}
	c.pkg.addFile(f)
	for name, constant := range others(f.Name.Name) {
		c.pkg.add(name, constant)
	}
	ast.Walk(goTexts{c: c}, f)
	return c
}

// goTexts collects the joined names of a file.
type goTexts struct {
	c     *goConstants
	whole ast.Expr
	fn    ast.Node
}

// Visit is ast.Visitor.
func (t goTexts) Visit(n ast.Node) ast.Visitor {
	switch n := n.(type) {
	case nil:
		return nil
	case *ast.FuncDecl, *ast.FuncLit:
		if t.fn == nil {
			t.fn = n
		}
	case *ast.ParenExpr:
		return t
	case *ast.BinaryExpr, *ast.CallExpr:
		if call, ok := n.(*ast.CallExpr); ok && t.whole != nil && repeats(call) {
			t.c.texts[repeatName] = append(t.c.texts[repeatName], goText{t.c.lineOf(call.Pos()), t.whole, t.fn})
		}
		if e := n.(ast.Expr); joins(e) {
			if t.whole == nil {
				t.whole = e
			}
			return t
		}
	case *ast.Ident:
		if t.whole != nil {
			t.c.texts[n.Name] = append(t.c.texts[n.Name], goText{t.c.lineOf(n.Pos()), t.whole, t.fn})
		}
		return nil
	}
	t.whole = nil
	return t
}

// joins reports whether e makes one text of several.
func joins(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.BinaryExpr:
		return e.Op == token.ADD
	case *ast.CallExpr:
		s, ok := e.Fun.(*ast.SelectorExpr)
		return ok && s.Sel.Name == "Sprintf"
	}
	return false
}

// only reports whether every one of names, on the lines from first to last, stands in a
// text made of nothing but constants. Not only the names count: the text may hold a
// variable the rule did not name. False for no answer (c is nil).
func (c *goConstants) only(names []string, first, last int) bool {
	if c == nil {
		return false
	}
	for _, name := range names {
		all := c.texts[name]
		from, _ := slices.BinarySearchFunc(all, first, func(t goText, line int) int { return t.line - line })
		if from == len(all) || all[from].line > last {
			return false
		}
		for _, t := range all[from:] {
			if t.line > last {
				break
			}
			if !c.constant(t.whole, t.fn) && !c.fixedQuery(t.whole, t.fn) {
				return false
			}
		}
	}
	return true
}

func (c *goConstants) constant(e ast.Expr, fn ast.Node) (yes bool) {
	if known, ok := c.known[e]; ok {
		return known
	}
	defer func() { c.known[e] = yes }()
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return c.constant(x.X, fn)
	case *ast.BinaryExpr:
		return joins(x) && c.constant(x.X, fn) && c.constant(x.Y, fn)
	case *ast.CallExpr:
		return joins(x) && !slices.ContainsFunc(x.Args, func(a ast.Expr) bool { return !c.constant(a, fn) })
	case *ast.Ident:
		local, isLocal := c.names(fn)[x.Name]
		global, isGlobal := c.pkg[x.Name]
		return (isLocal || isGlobal) && (local || !isLocal) && (global || !isGlobal)
	}
	return false
}

func (c *goConstants) names(fn ast.Node) goNames {
	if fn == nil {
		return nil
	}
	if _, ok := c.inFunc[fn]; !ok {
		c.inFunc[fn] = inFunction(fn)
	}
	return c.inFunc[fn]
}

// goPackages reads the package-level names of a scan's Go files, a directory at a time
// and only when a finding asks.
type goPackages struct {
	files map[string][]string           // by directory: the files to read
	names map[string]map[string]goNames // by directory, then package name
	// quoters are the functions that only quote a name, in the same way; see goquoted.go.
	quoters map[string]map[string]map[string]bool
}

func (p *goPackages) add(file, abs string) {
	if strings.HasSuffix(file, "_test.go") {
		return // not part of the package that runs
	}
	if p.files == nil {
		p.files = map[string][]string{}
	}
	dir := goDir(file)
	p.files[dir] = append(p.files[dir], abs)
}

func goDir(file string) string { return path.Dir(strings.ReplaceAll(file, "\\", "/")) }

// of returns what the files beside file declare for package pkg.
func (p *goPackages) of(file, pkg string) goNames {
	if p.names == nil {
		p.names = map[string]map[string]goNames{}
	}
	dir := goDir(file)
	if p.names[dir] == nil {
		p.names[dir] = map[string]goNames{}
		for _, abs := range p.files[dir] {
			f := parsePackageLevel(abs)
			if f == nil {
				continue
			}
			names := p.names[dir][f.Name.Name]
			if names == nil {
				names = goNames{}
				p.names[dir][f.Name.Name] = names
			}
			names.addFile(f)
		}
	}
	return p.names[dir][pkg]
}

// parsePackageLevel parses a file, or returns nil. It has a Reader of its own, so that a
// panic names this file and not the one a finding is in.
func parsePackageLevel(abs string) *ast.File {
	var r srcfile.Reader
	defer r.Close()
	content, err := r.Next(abs)
	if err != nil {
		return nil
	}
	f, err := parser.ParseFile(token.NewFileSet(), "", content, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	return f
}
