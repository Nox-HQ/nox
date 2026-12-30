package engine

import (
	"go/ast"
	"go/token"
)

// goFixedLocals marks the argument's identifier node, so a same-named
// identifier in another call cannot use its proof.
func goFixedLocals(fn *ast.FuncDecl) map[*ast.Ident]bool {
	if fn.Body == nil {
		return nil
	}
	type local struct {
		after token.Pos
		count int
		last  *ast.Ident
	}
	locals := map[string]local{}
	add := func(id *ast.Ident, value ast.Expr, after token.Pos) {
		if goFixedAddressLiteral(goAddressLead(value)) {
			locals[id.Name] = local{after: after}
		}
	}
	for _, stmt := range fn.Body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if s.Tok == token.DEFINE && len(s.Lhs) == 1 && len(s.Rhs) == 1 {
				if id, ok := s.Lhs[0].(*ast.Ident); ok {
					add(id, s.Rhs[0], s.End())
				}
			}
		case *ast.DeclStmt:
			d, ok := s.Decl.(*ast.GenDecl)
			if ok && d.Tok == token.VAR && len(d.Specs) == 1 {
				v := d.Specs[0].(*ast.ValueSpec)
				if len(v.Names) == 1 && len(v.Values) == 1 {
					add(v.Names[0], v.Values[0], s.End())
				}
			}
		}
	}
	if len(locals) == 0 {
		return nil
	}
	ast.Inspect(fn, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if l, found := locals[id.Name]; found {
				l.count++
				l.last = id
				locals[id.Name] = l
			}
		}
		return true
	})
	uses := map[*ast.Ident]bool{}
	for _, l := range locals {
		if l.count == 2 && l.last.Pos() >= l.after {
			uses[l.last] = true
		}
	}
	return uses
}
