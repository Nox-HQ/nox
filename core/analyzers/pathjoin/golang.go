package pathjoin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/srcfile"
)

// A path leaves its base directory only through what is joined behind it. In Go the parser
// says what that can be: a constant, an entry of a fixed list, or what every caller of an
// unexported function passes (#1450).

// goCode is the files of a scan's Go packages that run, read when a finding asks.
type goCode struct {
	files    map[string][]goFile // by directory
	packages map[string]*goPkg   // by directory and package name
	touched  map[string]bool     // see touchedElsewhere
}

type goFile struct{ path, abs string }

func (c *goCode) add(file, abs string) {
	if strings.HasSuffix(file, "_test.go") {
		return
	}
	if c.files == nil {
		c.files, c.packages = map[string][]goFile{}, map[string]*goPkg{}
	}
	c.files[goDir(file)] = append(c.files[goDir(file)], goFile{file, abs})
}

func goDir(file string) string { return path.Dir(strings.ReplaceAll(file, "\\", "/")) }

// goPkg is what one package declares and calls.
type goPkg struct {
	code   *goCode
	fset   *token.FileSet
	files  map[string]*ast.File
	consts map[string][]ast.Expr
	vars   map[string][]ast.Expr
	calls  map[string][]goCall // by the name of the function or method
	// other are the names that stand anywhere but in their declaration, a call, or
	// behind range: a function there is a value, and a list may change.
	other map[string]bool
	// filled are the fields a request may set.
	filled map[string]bool
	bound  map[*ast.FuncDecl]map[string][]goBinding
	reads  map[string]map[int]*goRead // by file and line
}

// goRead is what a line reads.
type goRead struct {
	fn    *ast.FuncDecl
	paths []ast.Expr
}

type goCall struct {
	args []ast.Expr
	fn   *ast.FuncDecl // the function it stands in, or nil
}

// of reads the package a file belongs to, or returns nil.
func (c *goCode) of(file string) *goPkg {
	dir := goDir(file)
	own := ""
	parsed := map[string]map[string]*ast.File{}
	if p, ok := c.packages[dir+" "+file]; ok {
		return p
	}
	fset := token.NewFileSet()
	for _, f := range c.files[dir] {
		tree := parseGo(fset, f.abs)
		if tree == nil {
			continue
		}
		name := tree.Name.Name
		if parsed[name] == nil {
			parsed[name] = map[string]*ast.File{}
		}
		parsed[name][f.path] = tree
		if f.path == file {
			own = name
		}
	}
	for _, files := range parsed {
		p := newGoPkg(c, fset, files)
		for f := range files {
			c.packages[dir+" "+f] = p
		}
	}
	if own == "" {
		c.packages[dir+" "+file] = nil
	}
	return c.packages[dir+" "+file]
}

// parseGo parses a file, or returns nil. It has a Reader of its own, so that a panic names
// this file and not the one a finding is in.
func parseGo(fset *token.FileSet, abs string) *ast.File {
	var r srcfile.Reader
	defer r.Close()
	content, err := r.Next(abs)
	if err != nil {
		return nil
	}
	f, err := parser.ParseFile(fset, "", content, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	return f
}

func newGoPkg(c *goCode, fset *token.FileSet, files map[string]*ast.File) *goPkg {
	p := &goPkg{
		code: c, fset: fset, files: files,
		consts: map[string][]ast.Expr{}, vars: map[string][]ast.Expr{}, calls: map[string][]goCall{},
		other: map[string]bool{}, filled: map[string]bool{},
		bound: map[*ast.FuncDecl]map[string][]goBinding{}, reads: map[string]map[int]*goRead{},
	}
	for name, f := range files {
		p.reads[name] = map[int]*goRead{}
		for _, d := range f.Decls {
			fn, _ := d.(*ast.FuncDecl)
			if g, ok := d.(*ast.GenDecl); ok {
				for _, b := range declared(g) {
					if g.Tok == token.CONST {
						p.consts[b.name] = append(p.consts[b.name], b.value)
					} else {
						p.vars[b.name] = append(p.vars[b.name], b.value)
					}
				}
			}
			p.read(d, fn, p.reads[name])
		}
	}
	return p
}

// read notes the calls, the other uses of a name, and the fields a request may fill.
func (p *goPkg) read(d ast.Decl, fn *ast.FuncDecl, reads map[int]*goRead) {
	fine := map[*ast.Ident]bool{}
	if fn != nil {
		fine[fn.Name] = true
	}
	ast.Inspect(d, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if at, ok := readsPath[callee(n)]; ok && len(n.Args) > at {
				line := p.fset.Position(n.Pos()).Line
				if reads[line] == nil {
					reads[line] = &goRead{fn: fn}
				}
				reads[line].paths = append(reads[line].paths, n.Args[at])
			}
			var name *ast.Ident
			switch f := n.Fun.(type) {
			case *ast.Ident:
				name = f
			case *ast.SelectorExpr:
				name = f.Sel
			}
			if name != nil {
				fine[name] = true
				p.calls[name.Name] = append(p.calls[name.Name], goCall{n.Args, fn})
			}
		case *ast.RangeStmt:
			if id, ok := n.X.(*ast.Ident); ok {
				fine[id] = true
			}
		case *ast.ValueSpec:
			for _, id := range n.Names {
				fine[id] = true
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				if s, ok := l.(*ast.SelectorExpr); ok && fromRequest(n.Rhs[min(i, len(n.Rhs)-1)]) {
					p.filled[s.Sel.Name] = true
				}
				if id, ok := l.(*ast.Ident); ok && n.Tok == token.DEFINE {
					fine[id] = true
				}
			}
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok && fromRequest(n.Value) {
				p.filled[id.Name] = true
			}
		case *ast.Field:
			if n.Tag != nil && requestTag.MatchString(n.Tag.Value) {
				for _, id := range n.Names {
					p.filled[id.Name] = true
				}
			}
		case *ast.Ident:
			if !fine[n] {
				p.other[n.Name] = true
			}
		}
		return true
	})
}

// requestTag is a struct tag that a body, a form or a query is read by. Configuration has
// yaml, toml or mapstructure.
var requestTag = regexp.MustCompile(`\b(?:json|form|query|uri|param|header|xml|schema):`)

var requestParts = map[string]bool{
	"FormValue": true, "PostFormValue": true, "Form": true, "PostForm": true, "URL": true, "Query": true,
	"DefaultQuery": true, "Param": true, "Params": true, "PathValue": true, "Header": true, "GetHeader": true,
	"Cookie": true, "Body": true, "Vars": true,
}

func fromRequest(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok && requestParts[s.Sel.Name] {
			found = true
		}
		return !found
	})
	return found
}

// goBinding is a place that gives a name a value.
type goBinding struct {
	name  string
	value ast.Expr // nil when it cannot be told
	list  bool     // an entry of value
	param int      // the parameter's place, from 1
}

func declared(d *ast.GenDecl) (out []goBinding) {
	for _, s := range d.Specs {
		if s, ok := s.(*ast.ValueSpec); ok {
			for i, id := range s.Names {
				b := goBinding{name: id.Name}
				if i < len(s.Values) {
					b.value = s.Values[i]
				}
				out = append(out, b)
			}
		}
	}
	return out
}

// bindings are the places in fn that give name a value, in whatever block, and those that
// let another do so.
func (p *goPkg) bindings(fn *ast.FuncDecl, name string) []goBinding {
	if fn == nil {
		return nil
	}
	if p.bound[fn] == nil {
		p.bound[fn] = allBindings(fn)
	}
	return p.bound[fn][name]
}

func allBindings(fn *ast.FuncDecl) map[string][]goBinding {
	out := map[string][]goBinding{}
	bind := func(e ast.Expr, b goBinding) {
		if id, ok := e.(*ast.Ident); ok {
			out[id.Name] = append(out[id.Name], b)
		}
	}
	place := map[*ast.Ident]int{}
	k := 0
	for _, f := range fn.Type.Params.List {
		for _, id := range f.Names {
			k++
			place[id] = k
		}
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.GenDecl:
			for _, b := range declared(n) {
				out[b.name] = append(out[b.name], b)
			}
		case *ast.Field:
			for _, id := range n.Names {
				bind(id, goBinding{param: place[id]})
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				b := goBinding{}
				// home, err := os.UserHomeDir(): the first is what the call is for. A plain
				// assignment may be one of several, in other functions too.
				if n.Tok == token.DEFINE && i < len(n.Rhs) {
					b.value = n.Rhs[i]
				}
				bind(l, b)
			}
		case *ast.RangeStmt:
			bind(n.Key, goBinding{})
			bind(n.Value, goBinding{value: n.X, list: true})
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				bind(n.X, goBinding{})
			}
		}
		return true
	})
	return out
}

// fixed reports whether every path read on a line of file stays where the program put it.
func (c *goCode) fixed(file string, line int) bool {
	p := c.of(file)
	if p == nil || p.reads[file][line] == nil {
		return false
	}
	r := p.reads[file][line]
	return !slices.ContainsFunc(r.paths, func(e ast.Expr) bool { return !p.stays(e, r.fn, 0) })
}

var readsPath = map[string]int{"os.ReadFile": 0, "os.Open": 0, "os.Stat": 0, "os.Lstat": 0, "os.ReadDir": 0, "http.ServeFile": 2}

// callee is a call's function as pkg.Name, or "".
func callee(e ast.Expr) string {
	if call, ok := e.(*ast.CallExpr); ok {
		if s, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := s.X.(*ast.Ident); ok {
				return id.Name + "." + s.Sel.Name
			}
		}
	}
	return ""
}

// maxDepth bounds how many names and callers are followed, and maxValues how many texts a
// path may be.
const (
	maxDepth  = 6
	maxValues = 256
)

// stays reports whether e is a path in the program's own directory with only fixed parts
// behind it.
func (p *goPkg) stays(e ast.Expr, fn *ast.FuncDecl, depth int) bool {
	if depth > maxDepth {
		return false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return p.stays(x.X, fn, depth)
	case *ast.Ident:
		if b := p.bindings(fn, x.Name); len(b) == 1 && b[0].value != nil && !b[0].list {
			return p.stays(b[0].value, fn, depth+1)
		}
	case *ast.CallExpr:
		if name := callee(x); (name == "filepath.Join" || name == "path.Join") && len(x.Args) > 0 && !x.Ellipsis.IsValid() {
			if !p.stays(x.Args[0], fn, depth+1) && !p.ownBase(x.Args[0], fn, depth+1) {
				return false
			}
			return !slices.ContainsFunc(x.Args[1:], func(a ast.Expr) bool { return !p.inside(a, fn) })
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return (p.stays(x.X, fn, depth+1) || p.ownBase(x.X, fn, depth+1)) && p.inside(x.Y, fn)
		}
	}
	return p.inside(e, fn)
}

// inside reports whether e is a fixed text that climbs nowhere.
func (p *goPkg) inside(e ast.Expr, fn *ast.FuncDecl) bool {
	texts := p.texts(e, fn, 0)
	return len(texts) > 0 && !slices.ContainsFunc(texts, func(s string) bool {
		return slices.Contains(strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }), "..")
	})
}

// ownBase reports whether e is a directory of the program's own: one the rule takes for a
// base by its name, a field of the object the method belongs to, or the user's or the
// system's directory.
func (p *goPkg) ownBase(e ast.Expr, fn *ast.FuncDecl, depth int) bool {
	if ownDirs[callee(e)] {
		return true
	}
	switch x := e.(type) {
	case *ast.Ident:
		if constPiece.MatchString(x.Name) {
			return true
		}
		b := p.bindings(fn, x.Name)
		return depth <= maxDepth && len(b) == 1 && !b[0].list && p.ownBase(b[0].value, fn, depth+1)
	case *ast.SelectorExpr:
		id, ok := x.X.(*ast.Ident)
		if !ok || fn == nil || fn.Recv == nil || p.filled[x.Sel.Name] {
			return false
		}
		names := fn.Recv.List[0].Names
		return len(names) == 1 && names[0].Name == id.Name && len(p.bindings(fn, id.Name)) == 1
	}
	return false
}

var ownDirs = map[string]bool{
	"os.UserHomeDir": true, "os.UserConfigDir": true, "os.UserCacheDir": true, "os.TempDir": true, "os.Getwd": true, "os.MkdirTemp": true,
}

// texts are the texts e can be, or nil when that cannot be told.
func (p *goPkg) texts(e ast.Expr, fn *ast.FuncDecl, depth int) []string {
	if depth > maxDepth || e == nil {
		return nil
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return p.texts(x.X, fn, depth)
	case *ast.BasicLit:
		if s, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING {
			return []string{s}
		}
	case *ast.BinaryExpr:
		left, right := p.texts(x.X, fn, depth+1), p.texts(x.Y, fn, depth+1)
		if len(left)*len(right) > maxValues {
			return nil
		}
		var out []string
		for _, l := range left {
			for _, r := range right {
				out = append(out, l+r)
			}
		}
		return out
	case *ast.Ident:
		bound := p.bindings(fn, x.Name)
		if len(bound) == 0 {
			if c := p.consts[x.Name]; len(c) == 1 {
				return p.texts(c[0], nil, depth+1)
			}
			return nil
		}
		if len(bound) > 1 {
			return nil
		}
		switch b := bound[0]; {
		case b.param > 0:
			return p.passed(fn, b.param-1, depth+1)
		case b.list:
			return p.entries(b.value, fn, depth+1)
		default:
			return p.texts(b.value, fn, depth+1)
		}
	}
	return nil
}

// passed are the texts the package passes as fn's parameter at i, or nil when another may
// pass one too.
func (p *goPkg) passed(fn *ast.FuncDecl, i, depth int) []string {
	name := fn.Name.Name
	if fn.Name.IsExported() || p.other[name] {
		return nil
	}
	var out []string
	for _, call := range p.calls[name] {
		if i >= len(call.args) {
			return nil
		}
		texts := p.texts(call.args[i], call.fn, depth)
		if len(texts) == 0 || len(out)+len(texts) > maxValues {
			return nil
		}
		out = append(out, texts...)
	}
	return out
}

// entries are the texts in a list that nothing but a loop uses.
func (p *goPkg) entries(e ast.Expr, fn *ast.FuncDecl, depth int) []string {
	if id, ok := e.(*ast.Ident); ok {
		if p.other[id.Name] || id.IsExported() && p.code.touchedElsewhere(id.Name) {
			return nil
		}
		b := p.bindings(fn, id.Name)
		if len(b) == 0 {
			if v := p.vars[id.Name]; len(v) == 1 {
				return p.entries(v[0], nil, depth+1)
			}
			return nil
		}
		if len(b) > 1 {
			return nil
		}
		e = b[0].value
	}
	list, ok := e.(*ast.CompositeLit)
	if !ok || len(list.Elts) > maxValues {
		return nil
	}
	var out []string
	for _, el := range list.Elts {
		texts := p.texts(el, fn, depth+1)
		if len(texts) == 0 {
			return nil
		}
		out = append(out, texts...)
	}
	return out
}

var otherPackages = regexp.MustCompile(`(\brange\s+)?\b\w+\.([A-Z]\w*)`)

// touchedElsewhere reports whether another package uses an exported name for anything but
// a loop over it, and so may change it.
func (c *goCode) touchedElsewhere(name string) bool {
	if c.touched == nil {
		c.touched = map[string]bool{}
		for _, dir := range c.files {
			for _, f := range dir {
				c.touch(f.abs)
			}
		}
	}
	return c.touched[name]
}

func (c *goCode) touch(abs string) {
	var r srcfile.Reader
	defer r.Close()
	content, err := r.Next(abs)
	if err != nil {
		return
	}
	for _, m := range otherPackages.FindAllSubmatch(content, -1) {
		if len(m[1]) == 0 {
			c.touched[string(m[2])] = true
		}
	}
}
