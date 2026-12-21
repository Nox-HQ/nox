package archiveextract

import (
	"go/ast"
	"go/token"
	"strconv"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/source"
)

// goSinks are the os functions that create or change a file system entry at
// a path, with the index of that path. Writes through an *os.Root are method
// calls on the root, not these, and are confined by the kernel.
var goSinks = map[string]int{
	"os.Create": 0, "os.OpenFile": 0, "os.WriteFile": 0, "ioutil.WriteFile": 0,
	"os.Mkdir": 0, "os.MkdirAll": 0, "os.Chmod": 0, "os.Chtimes": 0, "os.Truncate": 0,
	"os.Symlink": 1, "os.Link": 1, "os.Rename": 1,
}

// goLinkers create a link from archive data.
var goLinkers = map[string]bool{"os.Symlink": true, "os.Link": true}

// goConfiners reduce a name to something that cannot leave the directory it
// is joined to: its last element, or a join that resolves links as it goes.
var goConfiners = map[string]bool{
	"filepath.Base": true, "path.Base": true,
	"securejoin.SecureJoin": true, "securejoin.SecureJoinVFS": true,
}

// goTextualChecks are containment checks made on the path's text.
var goTextualChecks = map[string]bool{
	"strings.HasPrefix": true, "filepath.Rel": true, "filepath.IsLocal": true,
	"filepath.Localize": true, "filepath.HasPrefix": true,
}

// goFile is one parsed Go file and what its functions do with paths.
type goFile struct {
	fset  *token.FileSet
	tar   map[string]bool // local names of archive/tar
	zip   map[string]bool // local names of archive/zip
	funcs map[string]*ast.FuncDecl
	// sinkParams: for a function in this file, the parameters whose value
	// reaches a goSink inside it, directly or through another such function.
	sinkParams map[string]map[int]bool
}

// ScanGo reports archive extraction in one Go file.
func ScanGo(path string, content []byte) []findings.Finding {
	if source.IsTestPath(path) {
		return nil
	}
	file, fset := source.ParseGoFile(path, content)
	if file == nil {
		return nil
	}
	g := &goFile{
		fset:  fset,
		tar:   source.ImportAliases(file, "archive/tar"),
		zip:   source.ImportAliases(file, "archive/zip"),
		funcs: map[string]*ast.FuncDecl{},
	}
	if len(g.tar) == 0 && len(g.zip) == 0 {
		return nil
	}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil && fd.Recv == nil {
			g.funcs[fd.Name.Name] = fd
		}
	}
	g.computeSinkParams()

	var out []findings.Finding
	for _, d := range file.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		if f, ok := g.extraction(path, fd); ok {
			out = append(out, f)
		}
	}
	return out
}

// callName is "pkg.Func" for a qualified call, or the bare name of a call to
// a function in this file.
func callName(ce *ast.CallExpr) string {
	switch fn := ce.Fun.(type) {
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			return id.Name + "." + fn.Sel.Name
		}
	case *ast.Ident:
		return fn.Name
	}
	return ""
}

// computeSinkParams finds, for each function in the file, which parameters
// reach a write, iterating so a helper calling a helper is followed.
func (g *goFile) computeSinkParams() {
	g.sinkParams = map[string]map[int]bool{}
	for changed := true; changed; {
		changed = false
		for name, fd := range g.funcs {
			idx := 0
			for _, field := range fd.Type.Params.List {
				names := field.Names
				if len(names) == 0 {
					idx++
					continue
				}
				for _, n := range names {
					if !g.sinkParams[name][idx] {
						tainted := g.propagate(fd.Body, map[string]bool{n.Name: true}, nil)
						if len(g.sinks(fd.Body, tainted, nil)) > 0 {
							if g.sinkParams[name] == nil {
								g.sinkParams[name] = map[int]bool{}
							}
							g.sinkParams[name][idx] = true
							changed = true
						}
					}
					idx++
				}
			}
		}
	}
}

// entryVars finds the variables in fd that hold an archive entry: a
// parameter typed as one, a tar reader's Next() result, or the value of a
// range over a zip reader's File list.
func (g *goFile) entryVars(fd *ast.FuncDecl) map[string]bool {
	entries := map[string]bool{}
	readers := map[string]bool{}
	for _, field := range fd.Type.Params.List {
		switch g.archiveType(field.Type) {
		case "entry":
			for _, n := range field.Names {
				entries[n.Name] = true
			}
		case "reader":
			for _, n := range field.Names {
				readers[n.Name] = true
			}
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		ce, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		name := callName(ce)
		if pkg, fn, ok := splitName(name); ok && fn == "NewReader" && g.tar[pkg] {
			if id, ok := as.Lhs[0].(*ast.Ident); ok {
				readers[id.Name] = true
			}
		}
		return true
	})
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			if len(v.Rhs) != 1 {
				return true
			}
			ce, ok := v.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Next" {
				if id, ok := sel.X.(*ast.Ident); ok && readers[id.Name] {
					if lhs, ok := v.Lhs[0].(*ast.Ident); ok {
						entries[lhs.Name] = true
					}
				}
			}
		case *ast.RangeStmt:
			if sel, ok := v.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "File" && len(g.zip) > 0 {
				if id, ok := v.Value.(*ast.Ident); ok {
					entries[id.Name] = true
				}
			}
		}
		return true
	})
	return entries
}

// archiveType says whether a parameter type is an archive entry or a tar or
// zip reader.
func (g *goFile) archiveType(t ast.Expr) string {
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	sel, ok := t.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	switch {
	case g.tar[pkg.Name] && sel.Sel.Name == "Header",
		g.zip[pkg.Name] && (sel.Sel.Name == "File" || sel.Sel.Name == "FileHeader"):
		return "entry"
	case g.tar[pkg.Name] && sel.Sel.Name == "Reader":
		return "reader"
	}
	return ""
}

func splitName(name string) (pkg, fn string, ok bool) {
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			return name[:i], name[i+1:], true
		}
	}
	return "", "", false
}

// mentions reports whether e uses a tainted variable, or an entry's name or
// link name, outside a confiner.
func mentions(e ast.Node, tainted, entries map[string]bool) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		switch v := n.(type) {
		case *ast.CallExpr:
			if goConfiners[callName(v)] {
				return false
			}
		case *ast.SelectorExpr:
			if id, ok := v.X.(*ast.Ident); ok && entries[id.Name] {
				switch v.Sel.Name {
				case "Name", "Linkname":
					found = true
				}
				return false
			}
			if inner, ok := v.X.(*ast.SelectorExpr); ok && v.Sel.Name == "Name" && inner.Sel.Name == "FileHeader" {
				if id, ok := inner.X.(*ast.Ident); ok && entries[id.Name] {
					found = true
				}
			}
		case *ast.Ident:
			if tainted[v.Name] {
				found = true
			}
		}
		return !found
	})
	return found
}

// propagate returns the variables in body derived from seed, or from an
// entry's name, through assignments, to a fixpoint.
func (g *goFile) propagate(body *ast.BlockStmt, seed, entries map[string]bool) map[string]bool {
	tainted := map[string]bool{}
	for k := range seed {
		tainted[k] = true
	}
	for changed := true; changed; {
		changed = false
		ast.Inspect(body, func(n ast.Node) bool {
			var lhs []ast.Expr
			var rhs []ast.Expr
			switch v := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = v.Lhs, v.Rhs
			case *ast.ValueSpec:
				for _, id := range v.Names {
					lhs = append(lhs, id)
				}
				rhs = v.Values
			default:
				return true
			}
			hit := false
			for _, r := range rhs {
				if mentions(r, tainted, entries) {
					hit = true
				}
			}
			if !hit {
				return true
			}
			for _, l := range lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name != "_" && !tainted[id.Name] {
					tainted[id.Name] = true
					changed = true
				}
			}
			return true
		})
	}
	return tainted
}

// sinks returns the calls in body that write at a derived path: a goSink, or
// a function in this file whose parameter reaches one.
func (g *goFile) sinks(body *ast.BlockStmt, tainted, entries map[string]bool) []*ast.CallExpr {
	var out []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := callName(ce)
		if at, ok := goSinks[name]; ok && at < len(ce.Args) && mentions(ce.Args[at], tainted, entries) {
			out = append(out, ce)
			return true
		}
		for i, a := range ce.Args {
			if g.sinkParams[name][i] && mentions(a, tainted, entries) {
				out = append(out, ce)
				break
			}
		}
		return true
	})
	return out
}

// checksText reports whether body makes a containment check on a path's
// text: a prefix, relative-path or locality test, or a comparison with "..".
func checksText(body ast.Node) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if goTextualChecks[callName(v)] {
				found = true
			}
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				if s, err := strconv.Unquote(v.Value); err == nil && (s == ".." || s == "../") {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// createsLinks reports whether body creates a symbolic or hard link.
func createsLinks(body ast.Node) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if ce, ok := n.(*ast.CallExpr); ok && goLinkers[callName(ce)] {
			found = true
		}
		return !found
	})
	return found
}

// extraction decides one function: it extracts when it writes at a path
// derived from an archive entry's name. No containment check is ARCHIVE-001;
// a textual check while the extraction also creates links is ARCHIVE-002.
func (g *goFile) extraction(path string, fd *ast.FuncDecl) (findings.Finding, bool) {
	entries := g.entryVars(fd)
	if len(entries) == 0 {
		return findings.Finding{}, false
	}
	tainted := g.propagate(fd.Body, nil, entries)
	sinks := g.sinks(fd.Body, tainted, entries)
	if len(sinks) == 0 {
		return findings.Finding{}, false
	}
	checked := checksText(fd.Body)
	links := createsLinks(fd.Body)
	// A helper the extraction hands an entry or a derived path to is part of
	// it: nox's own registry code checked in validateTarEntry(hdr, dst).
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		callee, ok := g.funcs[callName(ce)]
		if !ok || callee == fd {
			return true
		}
		for _, a := range ce.Args {
			if mentions(a, tainted, entries) || isEntry(a, entries) {
				checked = checked || checksText(callee.Body)
				links = links || createsLinks(callee.Body)
				break
			}
		}
		return true
	})
	rule, msg, cwe := RuleNoContainment, "Archive entry written to a path built from its name with no check that the path stays inside the destination", "CWE-22"
	switch {
	case !checked:
	case links:
		rule, msg, cwe = RuleTextualWithLinks, "Archive extraction confines entry paths by their text while also creating links from the archive", "CWE-59"
	default:
		return findings.Finding{}, false
	}
	pos := g.fset.Position(sinks[0].Pos())
	return newFinding(rule, msg, cwe, path, pos.Line, "go"), true
}

func isEntry(e ast.Expr, entries map[string]bool) bool {
	id, ok := e.(*ast.Ident)
	return ok && entries[id.Name]
}
