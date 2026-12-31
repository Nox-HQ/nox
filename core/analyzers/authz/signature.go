package authz

import (
	"go/ast"
	"go/token"
	"strings"

	"github.com/nox-hq/nox/core/source"
)

// A webhook has no user with a role: what authorizes it is the signature of its
// sender. signed proves for a Go handler that it checks one on every way, that a
// wrong one ends the request, and that nothing is changed before (#1506). It
// reads the statements of the handler one after the other, so a check in a
// branch, in a loop or after a call that may change something proves nothing.
// What it cannot tell stays reported.
func (ix *goIndex) signed(ref goBodyRef) bool {
	if ref.file == nil {
		return false
	}
	fn := goFuncAt(ref.file, ref.from)
	if fn.body == nil {
		return false
	}
	s := newSignatureScan(ix, ref.file, fn, false)
	return s.settled(func(ret *ast.ReturnStmt) bool { return ret != nil })
}

// goFuncNode is a function or a function literal, as the syntax tree has it.
type goFuncNode struct {
	typ  *ast.FuncType
	body *ast.BlockStmt
}

// goFuncAt returns the function whose body opens at offset from, or just after.
// A file is parsed once.
func goFuncAt(f *goFile, from int) goFuncNode {
	if f.funcNodes == nil {
		f.funcNodes = map[int]goFuncNode{}
		file, fset := source.ParseGoFile(f.path, f.raw)
		if file == nil {
			return goFuncNode{}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			var fn goFuncNode
			switch v := n.(type) {
			case *ast.FuncDecl:
				fn = goFuncNode{v.Type, v.Body}
			case *ast.FuncLit:
				fn = goFuncNode{v.Type, v.Body}
			}
			if fn.body != nil {
				f.funcNodes[fset.Position(fn.body.Lbrace).Offset] = fn
			}
			return true
		})
	}
	if fn, ok := f.funcNodes[from]; ok {
		return fn
	}
	return f.funcNodes[from-1]
}

type signatureScan struct {
	ix     *goIndex
	file   *goFile
	fn     goFuncNode
	helper bool // reading a function that the handler calls for the check

	mine    map[string]bool // the request, its answer and its context
	locals  map[string]bool // variables declared in the function
	fresh   map[string]bool // those that begin empty and share nothing
	digests map[string]bool // those that hold a digest it makes itself
}

func newSignatureScan(ix *goIndex, file *goFile, fn goFuncNode, helper bool) signatureScan {
	s := signatureScan{ix: ix, file: file, fn: fn, helper: helper, mine: map[string]bool{}, locals: map[string]bool{}, fresh: map[string]bool{}, digests: map[string]bool{}}
	for _, field := range fn.typ.Params.List {
		typ := field.Type
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		if sel, ok := typ.(*ast.SelectorExpr); ok && requestTypes[sel.Sel.Name] {
			for _, id := range field.Names {
				s.mine[id.Name] = true
			}
		}
	}
	reused := map[string]bool{}
	ast.Inspect(fn.body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			if v.Tok != token.DEFINE {
				for _, lhs := range v.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						reused[id.Name] = true
					}
				}
				return true
			}
			for _, lhs := range v.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					s.locals[id.Name] = true
					if _, made := v.Rhs[0].(*ast.CompositeLit); made && len(v.Lhs) == 1 && empty(v.Rhs[0]) {
						s.fresh[id.Name] = true
					}
					if call, ok := v.Rhs[0].(*ast.CallExpr); ok && len(v.Lhs) == 1 {
						pkg, name := s.callee(call)
						s.digests[id.Name] = strings.HasPrefix(pkg, "crypto/") && name == "New"
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range v.Names {
				s.locals[id.Name] = true
				s.fresh[id.Name] = len(v.Values) == 0
			}
		}
		return true
	})
	for name := range reused { // it may share something since
		delete(s.fresh, name)
		delete(s.digests, name)
	}
	return s
}

// settled walks the statements until a check of a signature has a failure that
// leaves in a way refuses accepts.
func (s signatureScan) settled(refuses func(*ast.ReturnStmt) bool) bool {
	list := s.fn.body.List
	for i, stmt := range list {
		if cond, ok := stmt.(*ast.IfStmt); ok && cond.Else == nil && refuses(lastReturn(cond.Body)) {
			kept := cond.Init
			if cond.Init == nil && i > 0 {
				kept = list[i-1]
			}
			if s.fails(cond.Cond, kept) {
				return s.harmless(cond) && (!s.helper || onlyRefuses(cond, refuses)) // nor may a wrong one change anything
			}
		}
		if ret, ok := stmt.(*ast.ReturnStmt); ok && s.helper && len(ret.Results) == 1 {
			call, ok := ret.Results[0].(*ast.CallExpr)
			return ok && s.kind(call) != notSignature && s.harmless(ret) // return hmac.Equal(…)
		}
		if !s.harmless(stmt) || s.helper && !onlyRefuses(stmt, refuses) {
			return false
		}
	}
	return false
}

// onlyRefuses reports whether no return in stmt says that all is well: a helper
// that does so before its check has a way around it.
func onlyRefuses(stmt ast.Stmt, refuses func(*ast.ReturnStmt) bool) bool {
	ok := true
	ast.Inspect(stmt, func(n ast.Node) bool {
		if ret, is := n.(*ast.ReturnStmt); is {
			ok = ok && refuses(ret)
		}
		return ok
	})
	return ok
}

func lastReturn(b *ast.BlockStmt) *ast.ReturnStmt {
	if len(b.List) == 0 {
		return nil
	}
	ret, _ := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ret
}

// signatureKind is what the last result of a call says about the signature.
type signatureKind int

const (
	notSignature signatureKind = iota
	trueIsRight
	oneIsRight
	nilIsRight
)

// fails reports whether cond holds whenever the check of a signature fails: the
// check stands in it, or in the statement kept. With || beside something else it
// still does, with && it does not.
func (s signatureScan) fails(cond ast.Expr, kept ast.Stmt) bool {
	switch v := cond.(type) {
	case *ast.ParenExpr:
		return s.fails(v.X, kept)
	case *ast.UnaryExpr:
		return v.Op == token.NOT && s.answer(v.X, kept) == trueIsRight
	case *ast.BinaryExpr:
		name := ""
		switch y := v.Y.(type) {
		case *ast.Ident:
			name = y.Name
		case *ast.BasicLit:
			name = y.Value
		}
		switch {
		case v.Op == token.LOR:
			return s.fails(v.X, kept) || s.fails(v.Y, kept)
		case v.Op == token.NEQ && name == "nil":
			return s.answer(v.X, kept) == nilIsRight
		case v.Op == token.NEQ && name == "1", v.Op == token.EQL && name == "0":
			return s.answer(v.X, kept) == oneIsRight
		case v.Op == token.NEQ && name == "true", v.Op == token.EQL && name == "false":
			return s.answer(v.X, kept) == trueIsRight
		}
	}
	return false
}

// answer is what x says: a check itself, or the variable that kept its last
// result.
func (s signatureScan) answer(x ast.Expr, kept ast.Stmt) signatureKind {
	switch v := x.(type) {
	case *ast.ParenExpr:
		return s.answer(v.X, kept)
	case *ast.CallExpr:
		return s.kind(v)
	case *ast.Ident:
		as, ok := kept.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return notSignature
		}
		last, ok := as.Lhs[len(as.Lhs)-1].(*ast.Ident)
		if call, isCall := as.Rhs[0].(*ast.CallExpr); ok && isCall && last.Name == v.Name && v.Name != "_" {
			return s.kind(call)
		}
	}
	return notSignature
}

// kind tells the calls that check a signature: by the package they come from,
// or by the code of a function of this package that makes one.
func (s signatureScan) kind(call *ast.CallExpr) signatureKind {
	pkg, name := s.callee(call)
	for _, arg := range call.Args {
		if empty(arg) { // with no secret, some of them check nothing
			return notSignature
		}
	}
	switch {
	case pkg == "crypto/hmac" && name == "Equal":
		return trueIsRight
	case pkg == "crypto/subtle" && name == "ConstantTimeCompare":
		return oneIsRight
	case strings.HasPrefix(pkg, "github.com/stripe/stripe-go") && strings.HasSuffix(pkg, "/webhook") &&
		(strings.HasPrefix(name, "ConstructEvent") || strings.HasPrefix(name, "ValidatePayload")):
		return nilIsRight
	case strings.HasPrefix(pkg, "github.com/google/go-github") && (name == "ValidatePayload" || name == "ValidateSignature"):
		return nilIsRight
	}
	if s.helper {
		return notSignature
	}
	return s.ownKind(call)
}

// empty reports nil, "", []byte("") and []byte{}.
func empty(x ast.Expr) bool {
	switch v := x.(type) {
	case *ast.Ident:
		return v.Name == "nil"
	case *ast.BasicLit:
		return v.Value == `""`
	case *ast.CompositeLit:
		return len(v.Elts) == 0
	case *ast.CallExpr:
		_, conversion := v.Fun.(*ast.ArrayType)
		return conversion && len(v.Args) == 1 && empty(v.Args[0])
	}
	return false
}

func (s signatureScan) ownKind(call *ast.CallExpr) signatureKind {
	if pkg, _ := s.callee(call); pkg != "" {
		return notSignature
	}
	text := ""
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		text = fn.Name
	case *ast.SelectorExpr:
		if id, ok := fn.X.(*ast.Ident); ok {
			text = id.Name + "." + fn.Sel.Name
		}
	}
	own, _ := s.ix.resolve(s.ix.pkgs[s.file.dir], s.file, text)
	if own == nil {
		return notSignature
	}
	fn := goFuncAt(own.file, own.body.start)
	if fn.body == nil || fn.typ.Results == nil || len(fn.typ.Results.List) == 0 {
		return notSignature
	}
	results := fn.typ.Results.List
	last, ok := results[len(results)-1].Type.(*ast.Ident)
	if !ok {
		return notSignature
	}
	kind := notSignature
	switch last.Name {
	case "error":
		kind = nilIsRight
	case "bool":
		kind = trueIsRight
	default:
		return notSignature
	}
	h := newSignatureScan(s.ix, own.file, fn, true)
	if !h.settled(func(ret *ast.ReturnStmt) bool {
		if ret == nil || len(ret.Results) == 0 {
			return false
		}
		last := ret.Results[len(ret.Results)-1]
		if kind == nilIsRight {
			return h.isError(last)
		}
		id, ok := last.(*ast.Ident)
		return ok && id.Name == "false"
	}) {
		return notSignature
	}
	return kind
}

// isError reports an expression that is an error for certain: a new one, or a
// variable of the package named for it. A plain err can be nil.
func (s signatureScan) isError(x ast.Expr) bool {
	switch v := x.(type) {
	case *ast.CallExpr:
		pkg, name := s.callee(v)
		return pkg == "errors" && name == "New" || pkg == "fmt" && name == "Errorf"
	case *ast.Ident:
		return len(v.Name) > 3 && strings.EqualFold(v.Name[:3], "err") && !s.locals[v.Name]
	}
	return false
}

// callee is the import path and the name of a function of another package.
func (s signatureScan) callee(call *ast.CallExpr) (pkg, name string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", ""
	}
	return s.file.imports[id.Name], sel.Sel.Name
}

// What may stand before the check. Anything else may change something.
var (
	requestTypes = map[string]bool{"Context": true, "Ctx": true, "Request": true, "ResponseWriter": true}
	// requestFields lead from a request or a context to the parts of the request.
	requestFields = map[string]bool{"Request": true, "Writer": true, "Header": true, "Body": true, "URL": true, "Form": true, "PostForm": true}
	// requestCalls read the request or write its answer.
	requestCalls = wordSet("Get Values Query Param Params GetHeader GetRawData GetString Cookie FormValue PostFormValue UserAgent Context Value " +
		"Body BodyRaw Read Close Bind BindJSON ShouldBind ShouldBindJSON ShouldBindBodyWith BodyParser QueryParam Request Response Header " +
		"Status SendStatus SendString Send JSON String NoContent Abort AbortWithStatus AbortWithStatusJSON AbortWithError WriteHeader Write Error Set Add")
	harmlessPackages = wordSet("bytes strings strconv errors time context unicode unicode/utf8 math regexp log log/slog encoding/hex encoding/base64")
	harmlessFuncs    = wordSet("io.ReadAll io.LimitReader io.NopCloser fmt.Errorf fmt.Sprintf fmt.Sprint fmt.Sprintln " +
		"encoding/json.Unmarshal encoding/json.NewDecoder encoding/json.Marshal net/http.Error net/http.MaxBytesReader net/http.StatusText")
	// writingFuncs write into their first argument.
	writingFuncs  = wordSet("io.Copy io.WriteString fmt.Fprint fmt.Fprintf fmt.Fprintln")
	logMethods    = wordSet("Print Printf Println Debug Debugf Info Infof Warn Warnf Error Errorf With WithError Msg Msgf Str Err")
	resultMethods = wordSet("Get Value String Bytes Sum Decode Error Err Msg Msgf Str Close Unix JSON Send SendString")
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// harmless reports whether a statement before the check is known to change
// nothing: it reads the request, computes the digest, answers or writes a log.
func (s signatureScan) harmless(stmt ast.Stmt) bool {
	ok := true
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.GoStmt, *ast.SendStmt, *ast.FuncLit, *ast.IndexListExpr, *ast.RangeStmt, *ast.ForStmt:
			ok = false
		case *ast.AssignStmt:
			for _, lhs := range v.Lhs {
				ok = ok && (v.Tok == token.DEFINE || s.local(lhs) || s.ofRequest(lhs))
			}
		case *ast.IncDecStmt:
			ok = ok && s.local(v.X)
		case *ast.UnaryExpr:
			ok = ok && (v.Op != token.AND || s.local(v.X)) // its address may be written to
		case *ast.CallExpr:
			ok = ok && s.harmlessCall(v)
		}
		return ok
	})
	return ok
}

// local reports whether x is a variable of the function, and no element or field
// of something that may live longer.
func (s signatureScan) local(x ast.Expr) bool {
	id, ok := x.(*ast.Ident)
	return ok && (id.Name == "_" || s.locals[id.Name])
}

// decodesAway reports a call that decodes into something other than an
// empty variable of the function.
func (s signatureScan) decodesAway(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !strings.Contains(sel.Sel.Name, "Bind") && !wordSet("Decode Unmarshal BodyParser")[sel.Sel.Name] || len(call.Args) == 0 {
		return false
	}
	into := call.Args[len(call.Args)-1]
	if strings.HasSuffix(sel.Sel.Name, "BindBodyWith") {
		into = call.Args[0]
	}
	if at, ok := into.(*ast.UnaryExpr); ok && at.Op == token.AND {
		id, ok := at.X.(*ast.Ident)
		return !ok || !s.fresh[id.Name]
	}
	return true // a pointer, wherever it leads
}

func (s signatureScan) harmlessCall(call *ast.CallExpr) bool {
	if s.decodesAway(call) {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.ArrayType:
		return true // []byte(x)
	case *ast.Ident:
		switch fn.Name {
		case "len", "cap", "make", "new", "string", "byte", "int", "int64", "min", "max", "panic":
			return true
		}
	case *ast.SelectorExpr:
		if pkg, name := s.callee(call); pkg != "" {
			switch full := pkg + "." + name; {
			case (writingFuncs[full] || full == "encoding/json.Unmarshal") && len(call.Args) == 0:
				return false // no code that compiles
			case writingFuncs[full]:
				id, ok := call.Args[0].(*ast.Ident)
				return ok && (s.mine[id.Name] || s.digests[id.Name])
			default:
				return harmlessPackages[pkg] || harmlessFuncs[full] || strings.HasPrefix(pkg, "crypto/") || s.kind(call) != notSignature
			}
		}
		if s.harmlessMethod(fn) {
			return true
		}
	}
	return s.kind(call) != notSignature
}

func (s signatureScan) harmlessMethod(fn *ast.SelectorExpr) bool {
	switch on := fn.X.(type) {
	case *ast.CallExpr:
		return resultMethods[fn.Sel.Name] && s.harmlessCall(on)
	case *ast.Ident:
		return s.mine[on.Name] && requestCalls[fn.Sel.Name] || s.digests[on.Name] || (on.Name == "log" || on.Name == "logger") && logMethods[fn.Sel.Name]
	case *ast.SelectorExpr:
		if on.Sel.Name == "log" || on.Sel.Name == "logger" {
			return logMethods[fn.Sel.Name]
		}
		if id, ok := on.X.(*ast.Ident); ok && harmlessPackages[s.file.imports[id.Name]] {
			return true // base64.StdEncoding.DecodeString
		}
		return s.ofRequest(on) && requestCalls[fn.Sel.Name]
	}
	return false
}

// ofRequest reports whether x is a part of the request, as r.Body or
// c.Request.Header.
func (s signatureScan) ofRequest(x ast.Expr) bool {
	sel, ok := x.(*ast.SelectorExpr)
	for ok && requestFields[sel.Sel.Name] {
		if id, is := sel.X.(*ast.Ident); is {
			return s.mine[id.Name]
		}
		sel, ok = sel.X.(*ast.SelectorExpr)
	}
	return false
}
