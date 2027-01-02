package ai

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// Two lines of a Go program name a prompt and log none (#1657): a count under a number verb,
//
//	fmt.Fprintf(w, "%d instructions\n", r.Prompts)
//
// and a question that the program itself puts, where every caller writes the text out:
//
//	func ask(prompt string) { fmt.Fprint(os.Stdout, prompt) }
//
// Both are read from the syntax alone. Nothing is worked out: no type, no variable, no constant.

// goLines is one Go file: its calls by the lines they begin and end on.
type goLines struct {
	fset         *token.FileSet
	imports      map[string]bool // fmt and log, where they are the real ones
	starts, ends map[int][]goCall
	others       map[string]bool // the fields it declares that are no plain number
	funcs        map[*ast.FuncDecl]*goFunc
	texts        map[goParam]bool
}

// goParam is a parameter of a function.
type goParam struct {
	fn   *ast.FuncDecl
	name string
}

// goCall is a call, and the function declaration it stands in.
type goCall struct {
	*ast.CallExpr
	fn *ast.FuncDecl
}

// line is the line in the file, whatever a //line comment says.
func (g *goLines) line(at token.Pos) int { return g.fset.PositionFor(at, false).Line }

// readGoLines reads a file; nil if it does not parse.
func readGoLines(content []byte) *goLines {
	g := &goLines{fset: token.NewFileSet(), imports: map[string]bool{}, starts: map[int][]goCall{}, ends: map[int][]goCall{}, others: map[string]bool{},
		funcs: map[*ast.FuncDecl]*goFunc{}, texts: map[goParam]bool{}}
	f, err := parser.ParseFile(g.fset, "", content, 0)
	if err != nil {
		return nil
	}
	for _, i := range f.Imports {
		if path, _ := strconv.Unquote(i.Path.Value); i.Name == nil && (path == "fmt" || path == "log") {
			g.imports[path] = true
		}
	}
	for _, d := range f.Decls {
		fn, _ := d.(*ast.FuncDecl)
		ast.Inspect(d, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				from, to := g.line(n.Pos()), g.line(n.End())
				g.starts[from] = append(g.starts[from], goCall{n, fn})
				g.ends[to] = append(g.ends[to], goCall{n, fn})
			case *ast.StructType:
				g.addFields(n)
			}
			return true
		})
	}
	return g
}

var goNumber = regexp.MustCompile(`^(?:u?int(?:8|16|32|64)?|float(?:32|64)|uintptr)$`)

// addFields notes the fields whose type, as it is written, is none of Go's own numbers.
func (g *goLines) addFields(s *ast.StructType) {
	for _, field := range s.Fields.List {
		typ, ok := field.Type.(*ast.Ident)
		if ok && typ.Obj == nil && goNumber.MatchString(typ.Name) {
			continue
		}
		for _, id := range field.Names {
			g.others[id.Name] = true
		}
	}
}

// maxLineCalls is how many calls may stand on the lines of a finding.
const maxLineCalls = 50

var goPrintName = regexp.MustCompile(`^(?:Fp|P)rint(?:f|ln)?$`)

func (g *goLines) prints(call goCall) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || call.Ellipsis.IsValid() || !goPrintName.MatchString(sel.Sel.Name) {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Obj == nil && g.imports[pkg.Name]
}

// onlyPrint returns the call of fmt or log on the lines if no other call is on them, but for its
// own arguments and for calls around it that begin on a line before.
func (g *goLines) onlyPrint(from, to int) (found goCall, ok bool) {
	var on []goCall
	for line := from; line <= to; line++ {
		if on = append(append(on, g.starts[line]...), g.ends[line]...); len(on) > 2*maxLineCalls {
			return found, false
		}
	}
	for _, call := range on {
		if call.CallExpr != found.CallExpr && g.prints(call) {
			if found.CallExpr != nil {
				return found, false
			}
			found = call
		}
	}
	if found.CallExpr == nil {
		return found, false
	}
	return found, !slices.ContainsFunc(on, func(call goCall) bool {
		around := call.Pos() < found.Pos() && call.End() > found.End()
		within := call.Pos() >= found.Pos() && call.End() <= found.End()
		return !within && (!around || g.line(call.Pos()) >= from)
	})
}

// logsNoPrompt reports that the lines hold one call, which prints a count or a question of the
// program itself.
func (g *goLines) logsNoPrompt(folder func() *goFolder, from, to int) bool {
	if g == nil {
		return false
	}
	call, ok := g.onlyPrint(from, to)
	if !ok {
		return false
	}
	name, args := call.Fun.(*ast.SelectorExpr).Sel.Name, call.Args
	if strings.HasPrefix(name, "F") {
		if len(args) == 0 || !isWriter(args[0]) {
			return false
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return false
	}
	if strings.HasSuffix(name, "f") && g.onlyCounts(args[0], args[1:]) {
		return true
	}
	if call.fn == nil || slices.ContainsFunc(args, func(a ast.Expr) bool { _, name := a.(*ast.Ident); return !name && !isGoText(a) }) {
		return false
	}
	return !slices.ContainsFunc(args, func(a ast.Expr) bool {
		id, name := a.(*ast.Ident)
		return name && !g.onlyTexts(folder, goParam{call.fn, id.Name})
	})
}

// onlyTexts reports a parameter that is handed on as it came, and that every caller writes out.
func (g *goLines) onlyTexts(folder func() *goFolder, p goParam) bool {
	known, ok := g.texts[p]
	if !ok {
		if g.funcs[p.fn] == nil {
			g.funcs[p.fn] = readGoFunc(p.fn)
		}
		at, text := g.funcs[p.fn].texts[p.name]
		known = text && folder().calledWithTexts(p.fn, at, g.funcs[p.fn].params)
		g.texts[p] = known
	}
	return known
}

// isGoText reports a string that is written out.
func isGoText(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

// isWriter reports a name, or a method without arguments such as cmd.OutOrStdout().
func isWriter(e ast.Expr) bool {
	if call, ok := e.(*ast.CallExpr); ok && len(call.Args) == 0 {
		e = call.Fun
	}
	_, name := e.(*ast.Ident)
	return name || isField(e)
}

// isField reports a field of something with a name: r.Prompts, r.DX.Metrics.Prompts.
func isField(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	for ok {
		if _, name := sel.X.(*ast.Ident); name {
			return true
		}
		sel, ok = sel.X.(*ast.SelectorExpr)
	}
	return false
}

// aboutAModelRe are the words of a prompt or an answer, in a name or a text.
var aboutAModelRe = regexp.MustCompile(`(?i)prompt|system_?message|completion|response`)

// onlyCounts reports a format that is written out and does not speak of a prompt, where each value
// named after one is a field under a number verb.
//
// The verb is the proof, as the type is often of a package that is not read. Where the file itself
// declares a field of that name, each has to be a number as well. A text under %d is a
// mistake that go vet reports, and Go prints it as an error, %!d(string=…). That holds the text, but
// no program logs its prompts that way.
func (g *goLines) onlyCounts(format ast.Expr, args []ast.Expr) bool {
	if !isGoText(format) {
		return false
	}
	text, err := strconv.Unquote(format.(*ast.BasicLit).Value)
	if err != nil || aboutAModelRe.MatchString(text) {
		return false
	}
	verbs, ok := goVerbs(text)
	if !ok || len(verbs) != len(args) {
		return false
	}
	counts := 0
	for i, a := range args {
		if !namesPrompt(a) {
			continue
		}
		if strings.IndexByte("dfFgGeE", verbs[i]) < 0 || !isField(a) || g.others[a.(*ast.SelectorExpr).Sel.Name] {
			return false
		}
		counts++
	}
	return counts > 0
}

// namesPrompt reports an expression with a name or a text about a prompt.
func namesPrompt(e ast.Expr) (found bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			found = found || aboutAModelRe.MatchString(n.Name)
		case *ast.BasicLit:
			found = found || aboutAModelRe.MatchString(n.Value)
		}
		return !found
	})
	return found
}

// goVerbs returns the verbs of a format in the order of its values; false if one takes its value
// from another place, or its width from a value.
func goVerbs(format string) (verbs []byte, ok bool) {
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		i++
		for i < len(format) && strings.IndexByte("-+# 0123456789.", format[i]) >= 0 {
			i++
		}
		switch {
		case i == len(format) || format[i] == '*' || format[i] == '[':
			return nil, false
		case format[i] != '%':
			verbs = append(verbs, format[i])
		}
	}
	return verbs, true
}

// goFolders holds the Go files of a scan by folder. A folder is read once, when it is asked about.
type goFolders struct {
	files map[string][]string // where the files are, by the folder as findings name it
	read  map[string]func() *goFolder
}

func newGoFolders() *goFolders {
	return &goFolders{files: map[string][]string{}, read: map[string]func() *goFolder{}}
}

// add takes one file, before any folder is asked about. What a test gives a function is no input.
func (p *goFolders) add(path, abs string) {
	if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
		return
	}
	dir := filepath.Dir(path)
	if p.files[dir] == nil {
		p.read[dir] = sync.OnceValue(func() *goFolder { return readGoFolder(filepath.Dir(abs), p.files[dir]) })
	}
	p.files[dir] = append(p.files[dir], abs)
}

func (p *goFolders) of(path string) *goFolder {
	if read := p.read[filepath.Dir(path)]; read != nil {
		return read()
	}
	return nil
}

// The most of one folder that is read. Each node is visited once.
const (
	maxFolderBytes = 4 << 20
	maxFolderNodes = 2_000_000
)

// goFolder is how the names of a folder are used.
type goFolder struct {
	names   map[string]*goName
	special map[string]bool // the words of //go: and //export comments
	string  bool            // a type of its own is called string
}

// goName is a name: of one function, as far as it goes, and the calls of it.
type goName struct {
	declared int
	other    bool // it stands somewhere as anything else, or in a file that not every system builds
	calls    []*ast.CallExpr
}

// readGoFolder reads a folder; nil if the scan was not given all of it that can call a function of
// it, or if a file does not parse.
func readGoFolder(dir string, given []string) *goFolder {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	known := map[string]bool{}
	for _, at := range given {
		known[filepath.Base(at)] = true
	}
	for _, e := range entries {
		name := e.Name()
		switch strings.ToLower(filepath.Ext(name)) {
		case ".s", ".sx", ".syso":
			return nil
		case ".go":
			if !strings.HasSuffix(name, "_test.go") && !known[name] {
				return nil
			}
		}
	}
	d := &goFolder{names: map[string]*goName{}, special: map[string]bool{}}
	size, nodes := 0, 0
	for _, at := range given {
		src, err := os.ReadFile(at)
		if size += len(src); err != nil || size > maxFolderBytes {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil
		}
		nodes += d.add(f, tagged(filepath.Base(at), f), maxFolderNodes-nodes)
		if nodes >= maxFolderNodes {
			return nil
		}
	}
	return d
}

// tagged reports a file that is built only on some systems, by a comment or by its name.
func tagged(name string, f *ast.File) bool {
	for _, group := range f.Comments {
		for _, c := range group.List {
			if c.Pos() < f.Package && (strings.HasPrefix(c.Text, "//go:build") || strings.HasPrefix(c.Text, "// +build") || strings.HasPrefix(c.Text, "//+build")) {
				return true
			}
		}
	}
	none := build.Context{GOOS: "none", GOARCH: "none", Compiler: "gc", OpenFile: func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("package a\n")), nil // only its name is asked about
	}}
	ok, err := none.MatchFile("", name)
	return err != nil || !ok
}

// add notes the names of a file, and returns how many nodes it visited: no more than most.
func (d *goFolder) add(f *ast.File, tagged bool, most int) (nodes int) {
	for _, group := range f.Comments {
		for _, c := range group.List {
			if isSpecial(c.Text) {
				for _, word := range strings.Fields(c.Text) {
					d.special[word] = true
				}
			}
		}
	}
	declares, calls := map[*ast.Ident]*ast.FuncDecl{}, map[*ast.Ident]*ast.CallExpr{} // told by the node above
	ast.Inspect(f, func(n ast.Node) bool {
		nodes++
		if nodes > most {
			return false
		}
		switch n := n.(type) {
		case *ast.FuncDecl:
			declares[n.Name] = n
		case *ast.TypeSpec:
			d.string = d.string || n.Name.Name == "string"
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok {
				calls[id] = n
			}
		case *ast.Ident:
			if d.names[n.Name] == nil {
				d.names[n.Name] = &goName{}
			}
			d.names[n.Name].add(declares[n], calls[n], tagged)
		}
		return true
	})
	workcount.Add(workcount.UseScan, nodes)
	return nodes
}

func isSpecial(comment string) bool {
	return strings.HasPrefix(comment, "//go:") || strings.HasPrefix(comment, "//export")
}

// add notes one place. A name that has two declarations, or stands for more than a function, is given up.
func (g *goName) add(declares *ast.FuncDecl, calls *ast.CallExpr, tagged bool) {
	switch {
	case g.other:
		return
	case tagged:
		g.other = true
	case declares != nil:
		g.declared++
		g.other = g.declared > 1 || declares.Recv != nil || declares.Type.TypeParams != nil ||
			declares.Doc != nil && slices.ContainsFunc(declares.Doc.List, func(c *ast.Comment) bool { return isSpecial(c.Text) })
	case calls != nil:
		g.calls = append(g.calls, calls)
	default:
		g.other = true // a value, a field, a method or a variable of that name
	}
	if g.other {
		g.calls = nil
	}
}

// calledWithTexts reports an unexported function where every place of its name is a call that
// writes out the text for the parameter at a place.
func (d *goFolder) calledWithTexts(fn *ast.FuncDecl, at, params int) bool {
	name := fn.Name.Name
	if d == nil || d.string || fn.Recv != nil || ast.IsExported(name) || d.special[name] {
		return false
	}
	g := d.names[name]
	if g == nil || g.other || g.declared != 1 || len(g.calls) == 0 {
		return false
	}
	return !slices.ContainsFunc(g.calls, func(call *ast.CallExpr) bool {
		workcount.Add(workcount.UseScan, 1)
		return len(call.Args) != params || call.Ellipsis.IsValid() || !isGoText(call.Args[at])
	})
}

// goFunc is what a function does with its parameters.
type goFunc struct {
	params int
	texts  map[string]int // the places of those of type string that it only hands on
}

// readGoFunc looks through a function once. A parameter is only handed on if it stands in the body
// as an argument of its own and nowhere else: it is not set, not declared again, and nothing takes
// its address. A function without a body has none.
func readGoFunc(fn *ast.FuncDecl) *goFunc {
	out := &goFunc{texts: map[string]int{}}
	if fn.Body == nil {
		return out
	}
	all, handed := map[string]int{}, map[string]int{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		workcount.Add(workcount.UseScan, 1)
		switch n := n.(type) {
		case *ast.Ident:
			all[n.Name]++
		case *ast.CallExpr:
			for _, a := range n.Args {
				if id, ok := a.(*ast.Ident); ok {
					handed[id.Name]++
				}
			}
		}
		return true
	})
	for _, field := range fn.Type.Params.List {
		typ, plain := field.Type.(*ast.Ident)
		for _, id := range field.Names {
			if plain && typ.Name == "string" && all[id.Name] > 0 && all[id.Name] == handed[id.Name] {
				out.texts[id.Name] = out.params
			}
			out.params++
		}
	}
	return out
}
