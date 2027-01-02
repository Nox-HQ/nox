package sqltext

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/internal/gofile"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/srcfile"
)

// A name cannot be bound as a parameter, so a driver quotes it (#1561). A statement is no finding
// if its text is nothing but literals and what such a quoter returns, each where SQL can read only
// a table, and a query gets it as it is. Everything else stays as it was judged before.

// goQuoted is what is known of the quoted statements of a file.
type goQuoted struct {
	whole map[ast.Expr]bool // the texts that are such statements
	calls [][2]int          // the lines of the queries that get one
	upTo  map[int]int       // by line of such a query, its last line
	other map[int]bool      // the lines of calls with something on them that is not known to be harmless
}

// quotedIn finds them, in one pass over the file.
func (c *goConstants) quotedIn() *goQuoted {
	if c.quoted != nil {
		return c.quoted
	}
	q := &goQuoted{whole: map[ast.Expr]bool{}, upTo: map[int]int{}, other: map[int]bool{}}
	c.quoted = q
	pq, pgx := c.quoters()
	if pq == "" && pgx == "" && (c.beside == nil || len(c.beside()) == 0) {
		return q
	}
	safe := map[ast.Node]bool{} // the queries of calls
	ast.Inspect(c.file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !c.spend(1) || !c.isQuery(call) {
			return true
		}
		lines := [2]int{c.lineOf(call.Pos()), c.lineOf(call.End())}
		for _, arg := range call.Args {
			e := ast.Unparen(arg)
			if readsTables(c.quotedText(e, pq, pgx, true)) {
				if to, _ := c.goes(e); to == toQuery {
					q.whole[e], safe[call] = true, true
				}
			}
		}
		if safe[call] {
			q.calls = append(q.calls, lines)
		}
		return true
	})
	for _, l := range q.calls {
		for line := l[0]; line <= l[1] && c.spend(1); line++ {
			q.upTo[line] = max(q.upTo[line], l[1])
		}
	}
	if len(safe) > 0 {
		ast.Walk(goBeside{c: c, q: q, safe: safe}, c.file)
	}
	return q
}

// goBeside notes the lines of quoted queries that hold anything else which is not known to be
// harmless. It names what is; all other syntax keeps the finding.
type goBeside struct {
	c    *goConstants
	q    *goQuoted
	safe map[ast.Node]bool // the quoted queries
	in   goPlace
}

// goPlace is where in the file a node stands.
type goPlace int

const (
	outside         goPlace = iota
	besideText              // in a quoted query, beside its text
	quotedStatement         // in its text, which quotedText has read
)

// Visit is ast.Visitor.
func (b goBeside) Visit(n ast.Node) ast.Visitor {
	if n == nil || !b.c.spend(1) {
		return nil // quotedRun says no when the work is spent
	}
	if e, ok := n.(ast.Expr); ok && b.q.whole[e] {
		b.in = quotedStatement
	}
	call, isCall := n.(*ast.CallExpr)
	switch {
	case b.in == quotedStatement:
		if isCall && !joins(call) {
			b.in = besideText // a quoter: what it is given was not read
		}
	case b.safe[n]:
		b.in = besideText
	case !b.harmless(n):
		b.note(n)
	}
	return b
}

// harmless reports syntax that makes no text of several and runs none. What stands in it is
// judged by itself.
func (b goBeside) harmless(n ast.Node) bool {
	switch n := n.(type) {
	case *ast.Ident, *ast.SelectorExpr, *ast.ParenExpr, *ast.StarExpr, *ast.UnaryExpr, *ast.IndexExpr:
		return true
	case *ast.BasicLit:
		return n.Kind != token.STRING || !sqlText.MatchString(n.Value)
	case *ast.BinaryExpr:
		return n.Op != token.ADD
	case *ast.CallExpr:
		return !joins(n) && !b.c.isQuery(n) && b.in == besideText
	case *ast.CompositeLit:
		return b.in == besideText // pgx.Identifier{schema, "orders"}
	case *ast.AssignStmt:
		return n.Tok == token.ASSIGN || n.Tok == token.DEFINE
	case *ast.ExprStmt, *ast.ReturnStmt, *ast.DeferStmt, *ast.IfStmt, *ast.BlockStmt, *ast.DeclStmt, *ast.GenDecl, *ast.ValueSpec:
		return true
	}
	return false
}

// note marks the lines where n begins, ends and has its sign: what stands between is visited, too.
// A text is marked on all its lines.
func (b goBeside) note(n ast.Node) {
	first, last := b.c.lineOf(n.Pos()), b.c.lineOf(n.End())
	b.q.other[first], b.q.other[last] = true, true
	switch n := n.(type) {
	case *ast.BinaryExpr:
		b.q.other[b.c.lineOf(n.OpPos)] = true
	case *ast.BasicLit:
		for line := first; line < last && b.c.spend(1); line++ {
			b.q.other[line] = true
		}
	}
}

// quotedRun reports the lines first to last as part of a query that gets a quoted statement, with
// nothing else on them that a finding could be about.
func (c *goConstants) quotedRun(first, last int) bool {
	if c == nil {
		return false
	}
	q := c.quotedIn()
	inside := c.spend(1) && q.upTo[first] >= last
	for line := first; inside && line <= last; line++ {
		inside = !q.other[line]
	}
	return inside
}

// quoters returns the names under which the file imports the two packages that quote a name.
func (c *goConstants) quoters() (pq, pgx string) {
	for _, i := range c.file.Imports {
		path, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			continue
		}
		var at *string
		var name string
		switch {
		case path == "github.com/lib/pq":
			at, name = &pq, "pq"
		case pgxPath.MatchString(path):
			at, name = &pgx, "pgx"
		default:
			continue
		}
		if i.Name != nil {
			name = i.Name.Name
		}
		*at = name
	}
	return pq, pgx
}

var pgxPath = regexp.MustCompile(`^github\.com/jackc/pgx(?:/v\d+)?$`)

// isQuoter reports a call of a driver's quoter. Names are told apart only where the parser
// resolved them: a variable of the same name is not the package.
func (c *goConstants) isQuoter(e ast.Expr, pq, pgx string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	is := func(x ast.Expr, name string) bool {
		id, ok := x.(*ast.Ident)
		return ok && name != "" && id.Name == name && id.Obj == nil && c.resolved
	}
	switch s.Sel.Name {
	case "QuoteIdentifier":
		return len(call.Args) == 1 && is(s.X, pq)
	case "Sanitize":
		lit, ok := s.X.(*ast.CompositeLit)
		if !ok || len(call.Args) != 0 {
			return false
		}
		t, ok := lit.Type.(*ast.SelectorExpr)
		return ok && t.Sel.Name == "Identifier" && is(t.X, pgx)
	}
	return false
}

// isQuotingHelper reports a call of a function of this package that does nothing but return a
// quoted name, or two with a dot between.
func (c *goConstants) isQuotingHelper(e ast.Expr, pq, pgx string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || !c.resolved {
		return false
	}
	if id.Obj == nil { // declared in another file
		return c.beside != nil && c.beside()[id.Name]
	}
	fn, ok := id.Obj.Decl.(*ast.FuncDecl)
	return ok && c.onlyQuotes(fn, pq, pgx)
}

// onlyQuotes reports a function whose whole body returns what quoters give.
func (c *goConstants) onlyQuotes(fn *ast.FuncDecl, pq, pgx string) bool {
	if fn.Recv != nil || fn.Body == nil || len(fn.Body.List) != 1 {
		return false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) == 1 && wholeName.MatchString(c.quotedText(ast.Unparen(ret.Results[0]), pq, pgx, false))
}

// quotersOf returns the functions of a package that only quote a name. Such a function counts if its
// file is built on every system: a second one of its name would not compile then. One that is
// declared twice all the same is left out, and so is one that a comment ties to other code.
func (p *goPackages) quotersOf(file, pkg string) map[string]bool {
	dir := goDir(file)
	if p.quoters[dir] == nil {
		if p.quoters == nil {
			p.quoters = map[string]map[string]map[string]bool{}
		}
		p.quoters[dir] = readQuoters(p.files[dir])
	}
	return p.quoters[dir][pkg]
}

// readQuoters reads the files of a folder once, by package and name.
func readQuoters(files []string) map[string]map[string]bool {
	type declared struct{ pkg, name string }
	count, quotes, special := map[declared]int{}, map[declared]bool{}, map[string]bool{}
	for _, abs := range files {
		f, size := parseWhole(abs)
		workcount.Add(workcount.UseScan, size)
		if f == nil {
			continue
		}
		for _, group := range f.Comments {
			for _, comment := range group.List {
				if gofile.Special(comment.Text) {
					for _, word := range strings.Fields(comment.Text) {
						special[word] = true
					}
				}
			}
		}
		c := &goConstants{file: f, resolved: true}
		pq, pgx := c.quoters()
		always := !gofile.Tagged(filepath.Base(abs), f)
		for _, decl := range f.Decls {
			for _, name := range declares(decl) {
				at := declared{f.Name.Name, name}
				count[at]++
				fn, ok := decl.(*ast.FuncDecl)
				quotes[at] = ok && always && c.onlyQuotes(fn, pq, pgx)
			}
		}
	}
	out := map[string]map[string]bool{}
	for at, only := range quotes {
		if only && count[at] == 1 && !special[at.name] {
			if out[at.pkg] == nil {
				out[at.pkg] = map[string]bool{}
			}
			out[at.pkg][at.name] = true
		}
	}
	return out
}

// declares returns the names a declaration gives the package.
func declares(decl ast.Decl) (names []string) {
	switch decl := decl.(type) {
	case *ast.FuncDecl:
		if decl.Recv == nil {
			names = append(names, decl.Name.Name)
		}
	case *ast.GenDecl:
		for _, spec := range decl.Specs {
			switch spec := spec.(type) {
			case *ast.ValueSpec:
				for _, id := range spec.Names {
					names = append(names, id.Name)
				}
			case *ast.TypeSpec:
				names = append(names, spec.Name.Name)
			}
		}
	}
	return names
}

// parseWhole parses a file with its comments and tells its names apart; nil if it does not parse.
func parseWhole(abs string) (f *ast.File, size int) {
	var r srcfile.Reader
	defer r.Close()
	content, err := r.Next(abs)
	if err != nil {
		return nil, 0
	}
	f, err = parser.ParseFile(token.NewFileSet(), "", content, parser.ParseComments)
	if err != nil {
		return nil, len(content)
	}
	return f, len(content)
}

// namePart stands in a statement's text for what a quoter or a quoting helper gives.
const namePart = "\x00"

var wholeName = regexp.MustCompile(`^\x00(?:\.\x00)?$`)

// quotedText returns a text of literals and quoted names, with namePart for each name, or "" if
// there is anything else or no name. helpers allows calls of quoting helpers.
func (c *goConstants) quotedText(e ast.Expr, pq, pgx string, helpers bool) string {
	var text strings.Builder
	names := 0
	var add func(e ast.Expr, depth int) bool
	part := func(a ast.Expr) bool {
		a = ast.Unparen(a)
		if c.isQuoter(a, pq, pgx) || helpers && c.isQuotingHelper(a, pq, pgx) {
			names++
			text.WriteString(namePart)
			return true
		}
		return false
	}
	add = func(e ast.Expr, depth int) bool {
		if depth > 100 || !c.spend(1) {
			return false
		}
		switch x := ast.Unparen(e).(type) {
		case *ast.BasicLit:
			s, err := strconv.Unquote(x.Value)
			if x.Kind != token.STRING || err != nil || strings.Contains(s, namePart) || !c.spend(len(s)) {
				return false
			}
			text.WriteString(s)
			return true
		case *ast.BinaryExpr:
			return x.Op == token.ADD && add(x.X, depth+1) && add(x.Y, depth+1)
		case *ast.CallExpr:
			if part(x) {
				return true
			}
			return c.formatted(x, &text, part)
		}
		return false
	}
	if !add(e, 0) || names == 0 {
		return ""
	}
	return text.String()
}

// formatted writes what fmt.Sprintf makes of a literal format with %s and %v, if every argument
// is a quoted name.
func (c *goConstants) formatted(call *ast.CallExpr, text *strings.Builder, part func(ast.Expr) bool) bool {
	s, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != "Sprintf" || len(call.Args) == 0 || !slices.ContainsFunc(c.file.Imports, realFmt) {
		return false
	}
	pkg, ok := s.X.(*ast.Ident)
	if !ok || pkg.Name != "fmt" || pkg.Obj != nil || !c.resolved {
		return false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	format, err := strconv.Unquote(lit.Value)
	if err != nil || strings.Contains(format, namePart) || !c.spend(len(format)) {
		return false
	}
	args := call.Args[1:]
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			text.WriteByte(format[i])
			continue
		}
		i++
		if i >= len(format) {
			return false
		}
		switch {
		case format[i] == '%':
			text.WriteByte('%')
		case (format[i] == 's' || format[i] == 'v') && len(args) > 0 && part(args[0]):
			args = args[1:]
		default:
			return false
		}
	}
	return len(args) == 0
}

var (
	// What stands before a whole name where SQL can read nothing but a table: one of these
	// words, and at most one schema part with its dot.
	tableBefore = regexp.MustCompile(`(?i)\b(from|join|into|update|table)\s+(?:(?:only|if\s+exists)\s+)?(?:(?:\x00|[a-z_]\w*)\.)?$`)
	// A name called as a function reads as no table, and neither does what DISTINCT FROM compares.
	calledAfter  = regexp.MustCompile(`^(?:\.(?:\x00|\w+))?\s*\(`)
	distinctFrom = regexp.MustCompile(`(?i)\bdistinct\s+from\b`)
	// Quotes, comments, backslashes and $tag$ strings change what a word means.
	hides = regexp.MustCompile("[\\\\'\"`]|--|/\\*|\\$(?:\\$|[A-Za-z_]\\w*\\$)")
)

// readsTables reports a statement whose quoted names can only be tables. It keeps to plain
// statements: nothing that hides a word, and no bracket before a name.
func readsTables(sql string) bool {
	if sql == "" || hides.MatchString(sql) || distinctFrom.MatchString(sql) {
		return false
	}
	for i := 0; i < len(sql); i++ {
		if sql[i] != 0 {
			continue
		}
		before := sql[:i]
		m := tableBefore.FindStringSubmatch(before[max(0, len(before)-80):])
		if m == nil || strings.Contains(before, "(") {
			return false
		}
		if word := strings.ToLower(m[1]); (word == "from" || word == "join") && calledAfter.MatchString(sql[i+1:]) {
			return false
		}
	}
	return true
}
