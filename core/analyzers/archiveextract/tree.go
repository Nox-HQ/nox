package archiveextract

import (
	"go/ast"
	"go/token"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/source"
)

// goTree finds the functions of the other packages of a scanned module, so that
// a check of the path that stands in one of them is seen (#1505). A package is
// found through the module line of its go.mod: one of another module that only
// has the same folder name is not taken for it.
type goTree struct {
	read    func(abs string) ([]byte, error)
	files   map[string][]discovery.Artifact // Go files by folder
	modules map[string][]string             // folders by the module path of their go.mod
	loaded  map[string]map[string][]*ast.FuncDecl
}

func newGoTree(artifacts []discovery.Artifact, read func(string) ([]byte, error)) *goTree {
	t := &goTree{read: read, files: map[string][]discovery.Artifact{}, modules: map[string][]string{}, loaded: map[string]map[string][]*ast.FuncDecl{}}
	for _, art := range artifacts {
		slashed := filepath.ToSlash(art.Path)
		dir := path.Dir(slashed)
		switch {
		case path.Base(slashed) == "go.mod":
			if content, err := read(art.AbsPath); err == nil {
				if m := modulePath(content); m != "" {
					t.modules[m] = append(t.modules[m], dir)
				}
			}
		case strings.HasSuffix(art.Path, ".go") && !source.IsTestPath(art.Path):
			t.files[dir] = append(t.files[dir], art)
		}
	}
	return t
}

func modulePath(gomod []byte) string {
	for line := range strings.Lines(string(gomod)) {
		line, _, _ = strings.Cut(line, "//")
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "module" {
			if p, err := strconv.Unquote(fields[1]); err == nil {
				return p
			}
			return fields[1]
		}
	}
	return ""
}

// function returns every declaration of name in the package imported as pkg:
// more than one when build tags pick between files. None when the package is
// not in the tree, or when two modules of the tree claim the path.
func (t *goTree) function(pkg, name string) []*ast.FuncDecl {
	if t == nil || !ast.IsExported(name) {
		return nil
	}
	module, dir, longest := "", "", -1
	for m, dirs := range t.modules {
		if len(m) > longest && (pkg == m || strings.HasPrefix(pkg, m+"/")) {
			module, longest = m, len(m)
			if dir = dirs[0]; len(dirs) > 1 {
				dir = ""
			}
		}
	}
	if dir == "" {
		return nil
	}
	dir = path.Join(dir, strings.TrimPrefix(pkg, module))
	funcs, ok := t.loaded[dir]
	if !ok {
		funcs = map[string][]*ast.FuncDecl{}
		t.loaded[dir] = funcs
		for _, art := range t.files[dir] {
			content, err := t.read(art.AbsPath)
			if err != nil {
				continue
			}
			file, _ := source.ParseGoFile(art.Path, content)
			if file == nil {
				continue
			}
			for _, d := range file.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Body != nil {
					funcs[fd.Name.Name] = append(funcs[fd.Name.Name], fd)
				}
			}
		}
	}
	return funcs[name]
}

// verdict is what an expression says about a path: that it is inside, that it is
// outside, or nothing.
type verdict int

const (
	unknown verdict = iota
	inside
	outside
)

func (v verdict) not() verdict {
	switch v {
	case inside:
		return outside
	case outside:
		return inside
	}
	return unknown
}

// paramCheck follows one parameter through a function that checks its text.
type paramCheck struct {
	names   map[string]bool    // the parameter and what was made of it
	answers map[string]verdict // variables that hold what a check said
}

func (p *paramCheck) about(x ast.Node) bool {
	found := false
	ast.Inspect(x, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		found = found || ok && p.names[id.Name]
		return !found
	})
	return found
}

func (p *paramCheck) says(x ast.Expr) verdict {
	switch v := x.(type) {
	case *ast.ParenExpr:
		return p.says(v.X)
	case *ast.Ident:
		return p.answers[v.Name]
	case *ast.UnaryExpr:
		if v.Op == token.NOT {
			return p.says(v.X).not()
		}
	case *ast.BinaryExpr:
		switch v.Op {
		case token.LAND: // inside when each side holds
			if l, r := p.says(v.X), p.says(v.Y); l == inside || r == inside {
				return inside
			}
		case token.LOR: // outside when one side holds
			if l, r := p.says(v.X), p.says(v.Y); l == outside || r == outside {
				return outside
			}
		}
		// A comparison with ".." alone lets "../x" through and says nothing.
	case *ast.CallExpr:
		if len(v.Args) == 0 || !p.about(v.Args[0]) {
			return unknown
		}
		switch name := callName(v); {
		case name == "filepath.IsLocal":
			return inside
		case (name == "strings.HasPrefix" || name == "strings.Contains") && len(v.Args) == 2 && upward(v.Args[1]):
			return outside
		case name == "strings.HasPrefix" && len(v.Args) == 2:
			if _, written := v.Args[1].(*ast.BasicLit); !written { // "__MACOSX" picks names
				return inside
			}
		}
	}
	return unknown
}

// upward reports "..", "../" and ".." with a separator added.
func upward(x ast.Expr) bool {
	switch v := x.(type) {
	case *ast.BasicLit:
		return v.Value == `".."` || v.Value == `"../"`
	case *ast.BinaryExpr:
		return v.Op == token.ADD && upward(v.X)
	}
	return false
}

func (p *paramCheck) assign(as *ast.AssignStmt) {
	for i, lhs := range as.Lhs {
		id, ok := lhs.(*ast.Ident)
		if !ok || id.Name == "_" || id.Name == "err" {
			continue
		}
		rhs := as.Rhs[0]
		p.answers[id.Name] = unknown
		if len(as.Rhs) == len(as.Lhs) {
			rhs = as.Rhs[i]
			p.answers[id.Name] = p.says(rhs)
		}
		p.names[id.Name] = p.names[id.Name] || p.about(rhs)
	}
}

// checksParam reports whether fd checks the text of its parameter number n, or
// of what it made of it, on every way, and says no with false or an error. It
// reads the function's own statements in their order.
func checksParam(fd *ast.FuncDecl, n int) bool {
	p := paramCheck{names: map[string]bool{}, answers: map[string]verdict{}}
	i := 0
	for _, field := range fd.Type.Params.List {
		if len(field.Names) == 0 {
			i++
		}
		for _, id := range field.Names {
			if i == n && id.Name != "_" {
				p.names[id.Name] = true
			}
			i++
		}
	}
	if len(p.names) == 0 || answerOf(fd) == "" {
		return false
	}
	onlyInside := false // the statements before let nothing but a path inside say yes
	for i, stmt := range fd.Body.List {
		switch v := stmt.(type) {
		case *ast.AssignStmt:
			p.assign(v)
			continue
		case *ast.IfStmt:
			if init, ok := v.Init.(*ast.AssignStmt); ok {
				p.assign(init)
			}
			said := p.says(v.Cond)
			if v.Else == nil && said == outside && saysNo(v.Body) {
				return true
			}
			if v.Else == nil && said == inside && i+2 == len(fd.Body.List) {
				onlyInside = true
				continue
			}
		case *ast.ReturnStmt:
			if onlyInside {
				return returnsNo(v)
			}
			return len(v.Results) == 1 && p.says(v.Results[0]) == inside
		}
		if saysYes(stmt) || p.changedIn(stmt) {
			return false
		}
	}
	return false
}

// changedIn reports whether a statement may set one of the variables that the
// check goes by.
func (p *paramCheck) changedIn(stmt ast.Stmt) bool {
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				id, ok := lhs.(*ast.Ident)
				found = found || ok && (p.names[id.Name] || p.answers[id.Name] != unknown)
			}
		}
		return !found
	})
	return found
}

// answerOf is the type of a function's last result when it can refuse a path.
func answerOf(fd *ast.FuncDecl) string {
	if fd.Type.Results == nil || len(fd.Type.Results.List) == 0 {
		return ""
	}
	list := fd.Type.Results.List
	if id, ok := list[len(list)-1].Type.(*ast.Ident); ok && (id.Name == "bool" || id.Name == "error") {
		return id.Name
	}
	return ""
}

func saysNo(b *ast.BlockStmt) bool {
	if len(b.List) == 0 {
		return false
	}
	ret, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok && returnsNo(ret) && !saysYes(b)
}

// returnsNo reports a return of false or of an error made for it. A variable of
// the function can be nil.
func returnsNo(ret *ast.ReturnStmt) bool {
	if len(ret.Results) == 0 {
		return false
	}
	switch v := ret.Results[len(ret.Results)-1].(type) {
	case *ast.CallExpr:
		name := callName(v)
		return name == "errors.New" || name == "fmt.Errorf"
	case *ast.Ident:
		return v.Name == "false" || strings.HasPrefix(v.Name, "Err") // ErrOutside of the package
	}
	return false
}

// saysYes reports whether a statement before the check can end the function
// with true or no error.
func saysYes(stmt ast.Stmt) bool {
	failed := false // under "if err != nil", err is one
	if cond, ok := stmt.(*ast.IfStmt); ok {
		if ne, ok := cond.Cond.(*ast.BinaryExpr); ok && ne.Op == token.NEQ {
			x, _ := ne.X.(*ast.Ident)
			y, _ := ne.Y.(*ast.Ident)
			failed = x != nil && y != nil && x.Name == "err" && y.Name == "nil" && cond.Else == nil
		}
	}
	found := false
	ast.Inspect(stmt, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if ok && !returnsNo(ret) {
			last := ast.Expr(nil)
			if len(ret.Results) > 0 {
				last = ret.Results[len(ret.Results)-1]
			}
			id, ok := last.(*ast.Ident)
			found = found || !ok || id.Name != "err" || !failed
		}
		return !found
	})
	return found
}

// refusals are the calls whose "no" ends the loop's turn or the function before
// each of the sinks. The answer stands in the condition, or in a variable that
// the statement before it sets: true or no error lets the path through.
func refusals(body *ast.BlockStmt, sinks []*ast.CallExpr) map[*ast.CallExpr]string {
	out := map[*ast.CallExpr]string{}
	list := func(from, to token.Pos, stmts []ast.Stmt) {
		for i, s := range stmts {
			cond, ok := s.(*ast.IfStmt)
			if !ok || !leaves(cond.Body) || !guards(from, to, cond, sinks) {
				continue
			}
			kept := cond.Init
			if kept == nil && i > 0 {
				kept = stmts[i-1]
			}
			refusing(cond.Cond, kept, out)
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BlockStmt:
			list(v.Pos(), v.End(), v.List)
		case *ast.CaseClause:
			list(v.Pos(), v.End(), v.Body)
		}
		return true
	})
	return out
}

// guards reports whether every sink stands in the block of cond, after it.
func guards(from, to token.Pos, cond *ast.IfStmt, sinks []*ast.CallExpr) bool {
	for _, s := range sinks {
		if s.Pos() < cond.End() || s.Pos() < from || s.Pos() >= to {
			return false
		}
	}
	return true
}

// refusing adds the calls whose no makes cond true, by the type of their answer.
func refusing(cond ast.Expr, kept ast.Stmt, out map[*ast.CallExpr]string) {
	add := func(x ast.Expr, typ string) {
		if ce, ok := x.(*ast.CallExpr); ok {
			out[ce] = typ
			return
		}
		id, ok := x.(*ast.Ident)
		as, is := kept.(*ast.AssignStmt)
		if !ok || !is || len(as.Rhs) != 1 {
			return
		}
		last, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
		if ce, is := as.Rhs[0].(*ast.CallExpr); ok && is && last.Name == id.Name && id.Name != "_" {
			out[ce] = typ
		}
	}
	switch v := cond.(type) {
	case *ast.ParenExpr:
		refusing(v.X, kept, out)
	case *ast.UnaryExpr:
		if v.Op == token.NOT {
			add(v.X, "bool")
		}
	case *ast.BinaryExpr:
		id, _ := v.Y.(*ast.Ident)
		switch {
		case v.Op == token.LOR:
			refusing(v.X, kept, out)
			refusing(v.Y, kept, out)
		case id != nil && (v.Op == token.NEQ && id.Name == "nil"):
			add(v.X, "error")
		case id != nil && (v.Op == token.EQL && id.Name == "false"):
			add(v.X, "bool")
		}
	}
}

// leaves reports whether a block ends the loop's turn or the function.
func leaves(b *ast.BlockStmt) bool {
	if len(b.List) == 0 {
		return false
	}
	switch v := b.List[len(b.List)-1].(type) {
	case *ast.ReturnStmt, *ast.BranchStmt:
		return true
	case *ast.ExprStmt:
		ce, ok := v.X.(*ast.CallExpr)
		name := ""
		if ok {
			name = callName(ce)
		}
		return name == "panic" || name == "os.Exit" || strings.HasPrefix(name, "log.Fatal")
	}
	return false
}
