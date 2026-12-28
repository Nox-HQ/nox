package sqltext

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"slices"
	"sort"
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

// ofType is the name under which goNames keeps that a constant may have a type of its own.
// Such a type can print itself as it likes, and a variable takes it over.
func ofType(name string) string { return "type of " + name }

// plainText reports values that are nothing but finished text literals, with string as their type or
// none. Whether another constant has a type of its own, its name alone doesn't say.
func plainText(typ ast.Expr, values []ast.Expr) bool {
	if id, ok := typ.(*ast.Ident); typ != nil && (!ok || id.Name != "string") {
		return false
	}
	var literal func(e ast.Expr) bool
	literal = func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.BasicLit:
			return e.Kind == token.STRING && !asksFor.MatchString(e.Value)
		case *ast.ParenExpr:
			return literal(e.X)
		case *ast.BinaryExpr:
			return literal(e.X) && literal(e.Y)
		}
		return false
	}
	return !slices.ContainsFunc(values, func(e ast.Expr) bool { return !literal(e) })
}

// addDecl adds what a const or var declaration names.
func (n goNames) addDecl(d *ast.GenDecl) {
	for _, s := range d.Specs {
		if s, ok := s.(*ast.TypeSpec); ok && s.Name.Name == "string" {
			n.add(s.Name.Name, false) // string is another type here
		}
		if s, ok := s.(*ast.ValueSpec); ok {
			typed := d.Tok == token.CONST && (len(s.Values) != len(s.Names) || !plainText(s.Type, s.Values))
			for _, id := range s.Names {
				n.add(id.Name, d.Tok == token.CONST)
				if typed {
					n[ofType(id.Name)] = true
				}
			}
		}
	}
}

// addFile adds the names a file declares at package level.
func (n goNames) addFile(f *ast.File) {
	packages := databasePackages(f)
	for _, d := range f.Decls {
		if d, ok := d.(*ast.GenDecl); ok {
			n.addDecl(d)
			n.addDatabases(packages, nil, d)
		}
	}
}

// database is the name under which goNames keeps a variable that is a database, and nothing
// else of that name isn't. Only there does Query bind what comes after the
// text; what a type of the project does with it is its own.
func database(name string) string { return "database " + name }

// databaseField is that for the fields of the package's structs.
func databaseField(name string) string { return "field " + name }

// ownStruct is the name under which goNames keeps a struct of the package, if every type of
// that name is one, and none takes over the fields of another type.
func ownStruct(name string) string { return "struct " + name }

var (
	databasePackage = regexp.MustCompile(`^(?:database/sql|github\.com/jmoiron/sqlx|github\.com/jackc/pgx(?:/v\d+)?(?:/pgxpool)?)$`)
	opensDatabase   = regexp.MustCompile(`^(?:Open|OpenDB|Connect|ConnectContext|MustConnect|MustOpen|New|NewWithConfig|ConnectConfig)$`)
	partOfDatabase  = regexp.MustCompile(`^(?:Begin|BeginTx|Beginx|BeginTxx|MustBegin|Conn|Connx|Acquire|Unsafe)$`)
)

// databasePackages are the names a file has for packages whose types are databases.
func databasePackages(f *ast.File) map[string]bool {
	packages := map[string]bool{}
	for _, i := range f.Imports {
		if p := strings.Trim(i.Path.Value, "\"`"); databasePackage.MatchString(p) {
			name := importName(p)
			if i.Name != nil {
				name = i.Name.Name
			}
			packages[name] = true
		}
	}
	return packages
}

// addDatabases notes which names within node are databases. packages and vars are those of its file.
func (n goNames) addDatabases(packages map[string]bool, vars varTypes, node ast.Node) {
	isPackage := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && packages[id.Name]
	}
	typed := func(e ast.Expr) bool {
		if s, ok := e.(*ast.StarExpr); ok {
			e = s.X
		}
		s, ok := e.(*ast.SelectorExpr)
		return ok && isPackage(s.X)
	}
	ast.Inspect(node, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.TypeSpec:
			st, isStruct := node.Type.(*ast.StructType)
			for i := 0; isStruct && i < len(st.Fields.List); i++ {
				f := st.Fields.List[i]
				for _, id := range f.Names {
					n.add(databaseField(id.Name), typed(f.Type))
				}
				if len(f.Names) == 0 {
					n.add(databaseField(embedded(f.Type)), typed(f.Type))
					isStruct = typed(f.Type)
				}
			}
			n.add(ownStruct(node.Name.Name), isStruct)
			return false
		case *ast.StructType:
			return false // without a name: its fields are no variables
		case *ast.Field:
			for _, id := range node.Names {
				n.add(database(id.Name), typed(node.Type))
			}
		case *ast.ValueSpec:
			for _, id := range node.Names {
				n.add(database(id.Name), node.Type != nil && typed(node.Type))
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{node.Key, node.Value} {
				if id, ok := e.(*ast.Ident); ok {
					n.add(database(id.Name), false)
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				made := false
				if call, ok := node.Rhs[0].(*ast.CallExpr); ok && i == 0 {
					if s, ok := call.Fun.(*ast.SelectorExpr); ok {
						made = isPackage(s.X) && opensDatabase.MatchString(s.Sel.Name) || partOfDatabase.MatchString(s.Sel.Name) && n.isDatabase(s.X, vars)
					}
				}
				n.add(database(id.Name), made)
			}
		}
		return true
	})
}

// varTypes are the types of the variables of a file, "" once two of one name differ or
// the type isn't written there.
type varTypes map[string]string

func varTypesOf(f *ast.File) varTypes {
	types := varTypes{}
	add := func(name, typ string) {
		if before, known := types[name]; known && before != typ {
			typ = ""
		}
		types[name] = typ
	}
	named := func(e ast.Expr) string {
		if s, ok := e.(*ast.StarExpr); ok {
			e = s.X
		}
		if id, ok := e.(*ast.Ident); ok {
			return id.Name
		}
		return ""
	}
	ast.Inspect(f, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.TypeSpec:
			return false // its fields are no variables
		case *ast.Field:
			for _, id := range node.Names {
				add(id.Name, named(node.Type))
			}
		case *ast.ValueSpec:
			for _, id := range node.Names {
				add(id.Name, named(node.Type))
			}
		case *ast.AssignStmt:
			for _, e := range node.Lhs {
				if id, ok := e.(*ast.Ident); ok && node.Tok == token.DEFINE {
					add(id.Name, "")
				}
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{node.Key, node.Value} {
				if id, ok := e.(*ast.Ident); ok {
					add(id.Name, "")
				}
			}
		}
		return true
	})
	return types
}

// isDatabase reports whether e is a variable or a field that is a database: db, s.db. A
// field counts only where s is a struct of the package. In any other type, a field of that
// name may be anything.
func (n goNames) isDatabase(e ast.Expr, vars varTypes) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return n[database(e.Name)]
	case *ast.SelectorExpr:
		id, ok := e.X.(*ast.Ident)
		return ok && n[databaseField(e.Sel.Name)] && n[ownStruct(vars[id.Name])]
	}
	return false
}

// embedded is the name of a field that is written as its type alone: *store.DB is DB.
func embedded(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.StarExpr:
		return embedded(e.X)
	case *ast.IndexExpr:
		return embedded(e.X)
	case *ast.IndexListExpr:
		return embedded(e.X)
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.Ident:
		return e.Name
	}
	return ""
}

// importName is the name a package goes by if the import gives none: v5 is a version.
func importName(p string) string {
	base := path.Base(p)
	if versionName.MatchString(base) {
		base = path.Base(path.Dir(p))
	}
	return base
}

var versionName = regexp.MustCompile(`^v\d+$`)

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
	// in is the function the text itself is an argument of, "?" for anything else around it.
	in string
	fn ast.Node
}

// goConstants answers for one Go file which joined texts are constant.
type goConstants struct {
	pkg    goNames
	texts  map[string][]goText // by name, in the order of the file
	inFunc map[ast.Node]goNames
	known  map[ast.Expr]bool // by whole text
	inBody map[ast.Node]*goVariables
	// importsFmt: `import "fmt"`, by its own name.
	importsFmt bool
	// importsStrings: the same for `import "strings"`.
	importsStrings bool
	vars           varTypes
	imports        goNames // the packages, by the names they go by here
}

// newGoConstants reads a file. others are the package's other files; nil when the file
// does not parse.
func newGoConstants(content []byte, others func(pkg string) goNames) *goConstants {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", content, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	c := &goConstants{pkg: goNames{}, texts: map[string][]goText{}, inFunc: map[ast.Node]goNames{}, known: map[ast.Expr]bool{}, inBody: map[ast.Node]*goVariables{}, imports: goNames{}}
	for _, i := range f.Imports {
		name := strings.Trim(i.Path.Value[strings.LastIndex(i.Path.Value, "/")+1:], "\"`")
		if i.Name != nil {
			name = i.Name.Name
		}
		c.imports[name] = true
		if i.Name == nil { // the package in x/go-store/v2 may be store
			for _, part := range strings.FieldsFunc(importName(strings.Trim(i.Path.Value, "\"`")), func(r rune) bool { return r == '-' || r == '.' }) {
				c.imports[part] = true
			}
		}
		c.importsFmt = c.importsFmt || i.Name == nil && i.Path.Value == `"fmt"`
		c.importsStrings = c.importsStrings || i.Name == nil && i.Path.Value == `"strings"`
	}
	c.pkg.addFile(f)
	c.vars = varTypesOf(f)
	packages := databasePackages(f)
	for name := range c.vars {
		delete(packages, name) // it is something else here
	}
	c.pkg.addDatabases(packages, c.vars, f)
	for name, constant := range others(f.Name.Name) {
		c.pkg.add(name, constant)
		delete(c.vars, name) // a variable of the next file
	}
	ast.Walk(goTexts{c: c, fset: fset}, f)
	return c
}

// ofPackage reports a name that an import gives here: store.Query, store.DB.Query. The same
// name may be a variable in another function.
func (c *goConstants) ofPackage(e ast.Expr, fn ast.Node) bool {
	for {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			break
		}
		e = s.X
	}
	id, ok := e.(*ast.Ident)
	if !ok || !c.imports[id.Name] {
		return false
	}
	_, own := c.names(fn)[id.Name]
	return !own
}

// ofFixed reports a call of the package strings that gets fixed text: it returns such.
func (c *goConstants) ofFixed(call *ast.CallExpr, fn ast.Node) bool {
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := s.X.(*ast.Ident)
	return ok && pkg.Name == "strings" && c.importsStrings && !c.declares("strings", fn)
}

// goTexts collects the joined names of a file.
type goTexts struct {
	c     *goConstants
	fset  *token.FileSet
	whole ast.Expr
	in    string // see goText
	fn    ast.Node
}

// takesQuery are the methods that take a text as the query it is; what else they get is
// bound to it. Any other one, and a function of the project or of a package, can make another text of it: fmt.Sprint(text, name).
var takesQuery = regexp.MustCompile(`^(?:Query|QueryRow|Queryx|QueryRowx|Exec|MustExec|NamedExec|NamedQuery|Prepare|Select|Get|Raw)(?:Context)?$`)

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
	case *ast.BlockStmt:
		t.whole, t.in = nil, ""
		return t
	case *ast.BinaryExpr, *ast.CallExpr:
		if call, ok := n.(*ast.CallExpr); ok && !joins(call) {
			if t.whole != nil {
				return t // more is added to what it returns: the text around it counts
			}
			ast.Walk(t, call.Fun)
			name := "?" // also for a call inside another one: that gets the text in the end
			if fun, ok := call.Fun.(*ast.SelectorExpr); ok && t.in == "" && !t.c.ofPackage(fun.X, t.fn) && t.c.pkg.isDatabase(fun.X, t.c.vars) {
				name = fun.Sel.Name
			}
			t.in = name
			for _, arg := range call.Args {
				ast.Walk(t, arg)
			}
			return nil
		}
		if e := n.(ast.Expr); joins(e) {
			if t.whole == nil {
				t.whole = e
			}
			return t
		}
	case *ast.Ident:
		if t.whole != nil {
			t.c.texts[n.Name] = append(t.c.texts[n.Name], goText{t.fset.PositionFor(n.Pos(), false).Line, t.whole, t.in, t.fn})
		}
		return nil
	}
	t.whole = nil
	if _, ok := n.(ast.Expr); ok && t.in != "" {
		t.in = "?" // something is done with the text first
	}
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
// text made of nothing but fixed text. Not only the names count: the text may hold a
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
			fixed, known := c.known[t.whole]
			if !known {
				fixed = c.constant(t.whole, t.fn) || takesQuery.MatchString(t.in) && c.fixedText(t.whole, t.fn)
				c.known[t.whole] = fixed
			}
			if !fixed {
				return false
			}
		}
	}
	return true
}

// constant reports whether e is made of literals and constants.
func (c *goConstants) constant(e ast.Expr, fn ast.Node) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return c.constant(x.X, fn)
	case *ast.BinaryExpr:
		return joins(x) && c.constant(x.X, fn) && c.constant(x.Y, fn)
	case *ast.CallExpr:
		return (c.isSprintf(x, fn) || c.ofFixed(x, fn)) && !slices.ContainsFunc(x.Args, func(a ast.Expr) bool { return !c.constant(a, fn) })
	case *ast.Ident:
		return c.isConst(x.Name, fn)
	}
	return false
}

// fixedText reports whether e is made of literals, plain constants and variables that
// only ever get such text.
func (c *goConstants) fixedText(e ast.Expr, fn ast.Node) bool {
	if fn == nil {
		return false
	}
	v := c.variables(fn)
	return c.madeOf(e, fn, v, v.fixed)
}

func (c *goConstants) isConst(name string, fn ast.Node) bool {
	local, isLocal := c.names(fn)[name]
	global, isGlobal := c.pkg[name]
	return (isLocal || isGlobal) && (local || !isLocal) && (global || !isGlobal)
}

// declares reports whether the package or the function has the name for itself.
func (c *goConstants) declares(name string, fn ast.Node) bool {
	_, isLocal := c.names(fn)[name]
	_, isGlobal := c.pkg[name]
	return isLocal || isGlobal
}

// isSprintf reports a call of the package fmt's own Sprintf.
func (c *goConstants) isSprintf(call *ast.CallExpr, fn ast.Node) bool {
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := s.X.(*ast.Ident)
	return ok && s.Sel.Name == "Sprintf" && pkg.Name == "fmt" && c.importsFmt && !c.declares("fmt", fn)
}

// goVariables are the variables a function declares.
type goVariables struct {
	inside map[string][]goScope // while it is read: the blocks open here that declare a name
	// open are, by name, those for which every value they get is a fixed text (#1559):
	// `more := ""`, and `more = " AND id < ?"` in an if.
	open map[string]bool
	// scopes are where a name is declared, up to the end of the block it is declared in:
	// in order, and none touches another.
	scopes map[string][]goScope
}

type goScope struct{ from, to token.Pos }

// fixed reports whether id is such a variable. declared says first that no other one of its
// name, of the package or of a function around, can be meant.
func (v *goVariables) fixed(id *ast.Ident) bool { return v.open[id.Name] }

func (v *goVariables) declared(id *ast.Ident) bool {
	all := v.scopes[id.Name]
	i := sort.Search(len(all), func(i int) bool { return id.Pos() < all[i].to })
	return i < len(all) && all[i].from <= id.Pos()
}

// variables reads a function once. A variable that gets the value of another is fixed if
// that one is, so everything counts as fixed until a value says no.
func (c *goConstants) variables(fn ast.Node) *goVariables {
	if v, ok := c.inBody[fn]; ok {
		return v
	}
	v := &goVariables{open: map[string]bool{}, scopes: map[string][]goScope{}, inside: map[string][]goScope{}}
	c.inBody[fn] = v
	if c.declares("string", fn) || typeParameter("string", fn) {
		return v
	}
	values := v.read(fn)
	var no []string
	usedBy := map[string][]string{}
	for name, all := range values {
		v.open[name] = true
		for _, e := range all {
			if !c.madeOf(e, fn, v, func(id *ast.Ident) bool {
				usedBy[id.Name] = append(usedBy[id.Name], name)
				return true
			}) {
				no = append(no, name)
				break
			}
		}
	}
	for len(no) > 0 {
		name := no[len(no)-1]
		no = no[:len(no)-1]
		if v.open[name] {
			v.open[name] = false
			no = append(no, usedBy[name]...)
		}
	}
	return v
}

// typeParameter reports a method whose receiver names a type parameter so: Box[string].
func typeParameter(name string, fn ast.Node) (found bool) {
	if fn, ok := fn.(*ast.FuncDecl); ok && fn.Recv != nil {
		ast.Inspect(fn.Recv, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			found = found || ok && id.Name == name
			return !found
		})
	}
	return found
}

// asksFor is the place of a value in a text that is still to be filled in.
var asksFor = regexp.MustCompile(`%[-+#0-9.*\[\]]*[sdvq]`)

// madeOf reports whether e is made of literals, constants without a type of their own, and
// variables of which each is fine.
func (c *goConstants) madeOf(e ast.Expr, fn ast.Node, v *goVariables, fine func(*ast.Ident) bool) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		// A number can count up to any character, and %s asks for more text.
		return x.Kind == token.STRING && !asksFor.MatchString(x.Value)
	case *ast.ParenExpr:
		return c.madeOf(x.X, fn, v, fine)
	case *ast.BinaryExpr:
		return joins(x) && c.madeOf(x.X, fn, v, fine) && c.madeOf(x.Y, fn, v, fine)
	case *ast.CallExpr:
		return c.isSprintf(x, fn) && !slices.ContainsFunc(x.Args, func(a ast.Expr) bool {
			_, literal := a.(*ast.BasicLit)
			return !literal && !c.madeOf(a, fn, v, fine)
		})
	case *ast.Ident:
		if v.declared(x) {
			return fine(x) // a constant of the function is one with one value
		}
		_, inFunc := c.names(fn)[x.Name]
		return !inFunc && c.pkg[x.Name] && !c.pkg[ofType(x.Name)]
	}
	return false
}

// read returns what each name in a function is set to, in whatever block and also by a
// function value in it. nil stands for a value nothing is known about, and for any use
// that can change a variable in another way.
func (v *goVariables) read(fn ast.Node) map[string][]ast.Expr {
	values := map[string][]ast.Expr{}
	set := func(target, value ast.Expr) {
		if id, ok := ast.Unparen(target).(*ast.Ident); ok {
			values[id.Name] = append(values[id.Name], value)
		}
	}
	setAll := func(targets, to []ast.Expr) {
		for i, t := range targets {
			if len(to) == len(targets) {
				set(t, to[i])
			} else {
				set(t, nil)
			}
		}
	}
	jumps := false
	var around []ast.Node
	declare := func(target ast.Expr, from token.Pos) {
		id, ok := target.(*ast.Ident)
		for i := len(around) - 1; ok && i >= 0; i-- {
			switch around[i].(type) {
			case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause, *ast.IfStmt, *ast.ForStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt:
				v.scopes[id.Name] = append(v.scopes[id.Name], goScope{from, around[i].End()})
				v.inside[id.Name] = append(v.inside[id.Name], goScope{from, around[i].End()})
				return
			}
		}
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		if n == nil {
			around = around[:len(around)-1]
			return true
		}
		switch n := n.(type) {
		case *ast.Field: // a parameter, a named result
			for _, id := range n.Names {
				set(id, nil)
			}
		case *ast.ValueSpec:
			end := n.End()
			for i, id := range n.Names {
				typ, plain := n.Type.(*ast.Ident)
				plain = plain && typ.Name == "string"
				switch {
				case plain && len(n.Values) == 0:
					set(id, &ast.BasicLit{Kind: token.STRING, Value: `""`})
				case (plain || n.Type == nil) && len(n.Values) == len(n.Names):
					set(id, n.Values[i])
				default:
					set(id, nil)
				}
				declare(id, end)
			}
		case *ast.AssignStmt:
			switch {
			case n.Tok == token.DEFINE:
				setAll(n.Lhs, n.Rhs)
			case n.Tok != token.ASSIGN && n.Tok != token.ADD_ASSIGN:
				setAll(n.Lhs, nil)
			default:
				to := slices.Clone(n.Rhs)
				for i := range to {
					// Piece by piece, any text can come of literals.
					if i < len(n.Lhs) && v.again(n.Lhs[i], around) && !harmless(to[i], n.Tok) {
						to[i] = nil
					}
				}
				setAll(n.Lhs, to)
			}
			if n.Tok == token.DEFINE {
				end := n.End()
				for _, t := range n.Lhs {
					declare(t, end)
				}
			}
		case *ast.BranchStmt:
			jumps = jumps || n.Tok == token.GOTO
		case *ast.RangeStmt:
			setAll([]ast.Expr{n.Key, n.Value}, nil)
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				set(n.X, nil)
			}
		}
		around = append(around, n)
		return true
	})
	if jumps { // a loop that doesn't look like one
		for name := range values {
			values[name] = append(values[name], nil)
		}
	}
	for name, all := range v.scopes {
		slices.SortFunc(all, func(a, b goScope) int { return int(a.from - b.from) })
		merged := all[:1]
		for _, s := range all[1:] {
			if last := &merged[len(merged)-1]; s.from <= last.to {
				last.to = max(last.to, s.to)
			} else {
				merged = append(merged, s)
			}
		}
		v.scopes[name] = merged
	}
	return values
}

// again reports whether a variable can be set more than once by a statement: in a loop or
// a function value that it was not declared in.
func (v *goVariables) again(target ast.Expr, around []ast.Node) bool {
	id, ok := ast.Unparen(target).(*ast.Ident)
	if !ok {
		return false
	}
	in := v.inside[id.Name]
	for len(in) > 0 && in[len(in)-1].to < id.Pos() {
		in = in[:len(in)-1] // blocks do not cross, and the file is read in its order
	}
	v.inside[id.Name] = in
	for _, n := range around {
		var body *ast.BlockStmt
		switch n := n.(type) {
		case *ast.ForStmt:
			body = n.Body
		case *ast.RangeStmt:
			body = n.Body
		case *ast.FuncLit:
			body = n.Body
		}
		if body != nil && (len(in) == 0 || in[len(in)-1].from < body.Pos()) {
			return true
		}
	}
	return false
}

// placeholders are what a loop may add: the places of a list, `?,?,?`.
var placeholders = regexp.MustCompile("^[\"`][?,()\\s]*[\"`]$")

// harmless reports a value that makes no other text however often it is set or added.
func harmless(e ast.Expr, tok token.Token) bool {
	lit, ok := ast.Unparen(e).(*ast.BasicLit)
	return ok && (tok == token.ASSIGN || placeholders.MatchString(lit.Value))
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
