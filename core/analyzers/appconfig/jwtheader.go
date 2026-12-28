package appconfig

import (
	"go/ast"
	"go/token"
	"slices"
	"sort"
	"strconv"

	"github.com/nox-hq/nox/core/source"
)

// namesKey are the header fields that name a key the reader already has, and the
// two that say what the token is. Any other field is the sender's word: jwk, jku,
// x5c and x5u bring the key itself or say where to fetch it, alg chooses how it is
// checked, and a field of one's own can hold anything.
var namesKey = []string{"kid", "x5t", "x5t#S256", "typ", "cty"}

// readsOnlyKeyHeader reports whether the ParseUnverified call at off is there
// to read a field of the token's header, such as the key ID that chooses the
// key (#1551). A header has to be read before a signature can be checked; its
// claims must not be.
//
// The token has to stay in the function, in a name of its own, and every use of
// that name has to be `tok.Header["field"]` or a comparison with nil. The
// claims have to be a value written into the call, which nothing else can read.
// Everything else, and code that does not parse, is reported.
func readsOnlyKeyHeader(content []byte) func(off int) bool {
	file, fset := source.ParseGoFile("", content)
	return func(off int) bool {
		if file == nil {
			return false
		}
		offset := func(p token.Pos) int { return fset.Position(p).Offset }
		at := sort.Search(len(file.Decls), func(i int) bool { return offset(file.Decls[i].End()) > off })
		if at == len(file.Decls) {
			return false
		}
		fn, ok := file.Decls[at].(*ast.FuncDecl)
		if !ok || fn.Body == nil || off < offset(fn.Pos()) || offset(fn.End())-offset(fn.Pos()) > maxHeaderFunction {
			return false
		}
		name := unverifiedToken(fn.Body, fset, off)
		return name != "" && !isResult(fn, name) && onlyHeaderFields(fn, name)
	}
}

// maxHeaderFunction bounds the function read for each finding in it. What is
// longer than people write stays reported.
const maxHeaderFunction = 32 << 10

// unverifiedToken returns the name the ParseUnverified call around off gives
// its token, or "" when the token, its parts or its claims can be read in
// another way.
func unverifiedToken(body *ast.BlockStmt, fset *token.FileSet, off int) (name string) {
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.DEFINE || len(as.Lhs) != 3 || len(as.Rhs) != 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok || len(call.Args) != 2 || off < fset.Position(call.Pos()).Offset || off >= fset.Position(call.Lparen).Offset {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "ParseUnverified" || holdsParse(sel.X) || !isFreshValue(call.Args[1]) {
			return true
		}
		tok, _ := as.Lhs[0].(*ast.Ident)
		parts, _ := as.Lhs[1].(*ast.Ident)
		if tok != nil && tok.Name != "_" && parts != nil && parts.Name == "_" {
			name = tok.Name
		}
		return false
	})
	return name
}

// holdsParse reports whether another ParseUnverified stands in e, whose token this
// one says nothing about.
func holdsParse(e ast.Expr) (found bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		found = found || ok && id.Name == "ParseUnverified"
		return !found
	})
	return found
}

// isFreshValue: jwt.MapClaims{} or &jwt.RegisteredClaims{}. new(x) can hand on a
// value there is, so it doesn't count.
func isFreshValue(e ast.Expr) bool {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	lit, ok := e.(*ast.CompositeLit)
	return ok && len(lit.Elts) == 0
}

// isResult reports whether name is a named result, which a bare return hands on.
func isResult(fn *ast.FuncDecl, name string) (found bool) {
	ast.Inspect(fn, func(n ast.Node) bool {
		t, ok := n.(*ast.FuncType)
		if !ok || t.Results == nil {
			return true
		}
		for _, field := range t.Results.List {
			found = found || slices.ContainsFunc(field.Names, func(id *ast.Ident) bool { return id.Name == name })
		}
		return true
	})
	return found
}

// onlyHeaderFields reports whether fn defines name once, and uses it only there, for a
// field of the header, at least once, and beside nil.
func onlyHeaderFields(fn *ast.FuncDecl, name string) bool {
	allowed := map[*ast.Ident]bool{}
	allow := func(e ast.Expr) {
		if id, ok := e.(*ast.Ident); ok {
			allowed[id] = true
		}
	}
	written := map[ast.Expr]bool{}
	ok, reads, defined := true, false, 0
	ast.Inspect(fn, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for _, target := range v.Lhs {
				written[ast.Unparen(target)] = true
			}
			if v.Tok == token.DEFINE {
				allow(v.Lhs[0])
				if id, isID := v.Lhs[0].(*ast.Ident); isID && id.Name == name {
					defined++
				}
			}
		case *ast.RangeStmt:
			for _, target := range []ast.Expr{v.Key, v.Value} {
				if target != nil {
					written[ast.Unparen(target)] = true
				}
			}
		case *ast.IndexExpr:
			if written[v] {
				break
			}
			if sel, isSel := v.X.(*ast.SelectorExpr); isSel && sel.Sel.Name == "Header" && isHarmlessField(v.Index) {
				allow(sel.X)
				if id, isID := sel.X.(*ast.Ident); isID && id.Name == name {
					reads = true
				}
			}
		case *ast.BinaryExpr:
			if id, isID := v.Y.(*ast.Ident); isID && id.Name == "nil" {
				allow(v.X)
			}
		case *ast.SelectorExpr:
			allowed[v.Sel] = true // a field or method of that name, not the variable
		case *ast.Ident:
			ok = ok && (v.Name != name || allowed[v])
		}
		return ok
	})
	return ok && reads && defined == 1
}

func isHarmlessField(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	field, err := strconv.Unquote(lit.Value)
	return err == nil && slices.Contains(namesKey, field)
}
