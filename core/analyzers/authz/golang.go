package authz

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// Go routes: net/http ServeMux (including Go 1.22 "METHOD /path/{id}"
// patterns), Gin, Echo and Chi.
//
// There is no declaration to read, so the reader runs the registration code:
// each statement of a function is interpreted in order against a table of the
// routers in scope. `r := gin.Default()` creates one; `v1 := r.Group("/v1")`
// derives one with a prefix and the middleware its parent has at that moment;
// `r.Use(authMiddleware)` adds middleware to the router it is called on;
// `r.GET("/x", h)` registers a route that carries the middleware the router
// has right now. A function that receives a router (`func Register(rg
// *gin.RouterGroup)`) is run once per call site with the caller's router bound
// to the parameter, in the same package or in another package of the scanned
// tree that an import path resolves to.
//
// What it states, and no more:
//
//   - a route's Authn is middleware on the route (Gin/Echo arguments, a
//     wrapping call such as mux.Handle("/x", requireAuth(h))), on its group or
//     router at the point of registration, on a Chi router reached through
//     With or Route, or an inline check in the handler, judged by name with
//     authnName. Order matters in Gin, Chi and Echo groups, so a Use written
//     after a route does not cover it. Echo applies Echo-level Use at request
//     time, so there it covers every route.
//   - a router whose handler the program wraps (http.ListenAndServe(addr,
//     auth(mux)), Handler: auth(mux)) is authenticated as a whole;
//   - a router a function builds and returns (`return mux`, or behind a
//     wrapper such as `return securityHeaders(mux)`) is linked where a caller
//     serves it or mounts it with net/http Handle, through locals and wrapper
//     calls (`h := auth(srv.Handler()); top.Handle("/ui/", h)`); the
//     authentication-named wrapper on the way covers it. One no caller is seen
//     to serve or mount is opaque (Route.AuthnUnseen);
//   - a handler built by a constructor of the scanned tree
//     (`top.Handle(p, git.WebhookHandler(secret))`) is judged by the
//     constructor's body, which is where a signature check sits;
//   - a router the reader could not trace to its construction (a parameter
//     never bound, a struct field whose middleware is added in another
//     function) is opaque: its routes are listed, never claimed to be
//     unauthenticated, and never a lead.
//
// gorilla/mux joins through gorillamux.go. Routes registered through a function of the
// project that is handed the path are read at its calls (gohelper.go), and so are handlers
// served without a router. What it does not do: other routers, a path held in a constant or
// worked out (listed as unread), Chi Mount of a handler
// that is not a router built in the scanned tree, routers returned through
// interfaces or stored in maps, and middleware judged by anything but its name
// and the handler's own text.

var (
	goFuncRe        = regexp.MustCompile(`(?m)^func\s*(?:\(([^)]*)\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(`)
	goVersionRe     = regexp.MustCompile(`^v\d+$`)
	goMultiAssignRe = regexp.MustCompile(`^([A-Za-z_]\w*)\s*,\s*[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s*:?=`)
	goAssignRe      = regexp.MustCompile(`^(?:var\s+)?([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*(:=|=)([^=]|$)`)
	goStructRe      = regexp.MustCompile(`(?m)^type\s+\w+\s+struct\s*\{`)
	goFieldRe       = regexp.MustCompile(`(?m)^\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_]\w*\.[A-Za-z_]\w*)\s*(?://.*)?$`)
	goNotCallRe     = regexp.MustCompile(`^(?:if|else|for|switch|select|defer|go|return|case)\b\s*`)
	// goHandlerCtx: a statement that serves what it holds. `Handler` counts as
	// the http.Server field (Handler: x), not a .Handler() call: an assignment
	// h = uiAuth(ui.New().Handler(), oidc) wraps a router, it does not serve
	// it, and reading it as served credited a wrapper applied only on one
	// branch (#1278 review).
	// goServeCall: a call that serves the handler it is passed.
	goServeCall = regexp.MustCompile(`(?:^|\.)(?:ListenAndServe|ListenAndServeTLS|Serve|ServeTLS)$`)

	goHandlerCtx = regexp.MustCompile(`\bListenAndServe(?:TLS)?\b|\bServe\s*\(|\bHandler\s*:[^=]`)

	// goInlineAuthRe: the handler or middleware itself checks the caller.
	goInlineAuthRe = regexp.MustCompile(`(?i)\bStatusUnauthorized\b|\bStatusForbidden\b|\bUnauthorized\s*\(|\bForbidden\s*\(` +
		`|(?:Header\s*\.\s*Get|GetHeader|Get)\s*\(\s*"Authorization"|\bBasicAuth\s*\(\s*\)|\bParseWithClaims\b|\bjwt\s*\.\s*Parse` +
		`|\b(?:WriteHeader|AbortWithStatus|Error|Status)\s*\([^)]*\b40[13]\b|\bUserFromContext\b|\bFromContext\s*\(\s*\w*\s*\)\s*;?\s*(?:user|claims|principal)\b` +
		`|\bcurrentUser\b|\bgetSession\b|\bGetUserFromContext\b|\bsessions?\s*\.\s*(?:Get|Values|Default)\b`)

	goRouterTypes = map[goKind]map[string]bool{
		goGin:  {"Engine": true, "RouterGroup": true, "IRouter": true, "IRoutes": true},
		goEcho: {"Echo": true, "Group": true},
		goChi:  {"Router": true, "Mux": true},
		goMux:  {"Router": true},
		goStd:  {"ServeMux": true},
	}
	goVerbs = map[string]string{"GET": "GET", "POST": "POST", "PUT": "PUT", "DELETE": "DELETE", "PATCH": "PATCH", "HEAD": "HEAD", "OPTIONS": "OPTIONS", "CONNECT": "CONNECT", "TRACE": "TRACE"}
)

type goKind int

const (
	goStd goKind = iota + 1
	goGin
	goEcho
	goChi
	goMux // gorilla/mux
)

// goRoot is the application a tree of routers belongs to.
type goRoot struct {
	// wrap: the handler the program serves wraps this router in authentication.
	wrap string
	// late: Echo-level Use, which Echo applies when a request arrives.
	late string
	// loopback / exposed: where the program serves this router. Loopback-only
	// means every serve the reader saw names a loopback host; see listener.go.
	loopback, exposed bool
	// escaped: the function that built this router returned it, so where it
	// is served, and behind what, is decided by a caller. linked: a caller
	// was found. An escaped router that no caller links is opaque (#1250).
	escaped, linked bool
	// inner: the authentication-named wrapper the building function returned
	// the router behind; it covers every caller. bare: some caller serves or
	// mounts the router with no such wrapper, so a wrapper on another mount
	// does not cover it. multiParent: callers reach it from more than one
	// place, so what covers the router it hangs under does not cover it all
	// (#1278 review).
	inner                           string
	bare, multiParent, servedDirect bool
}

// goRouter is one router, group or sub-router.
type goRouter struct {
	kind   goKind
	root   *goRoot
	parent *goRouter
	prefix string
	authn  string
	authz  string
	opaque bool
	// inherited: what a parent contributed when this router was mounted late.
	inherited string
	engine    bool
	// late: gorilla/mux applies a router's middleware when a request matches
	// one of its routes, so a Use covers the routes written before it too.
	late string
	// mwText is the text of every middleware passed to this router, whatever
	// it is: AUTHN-002 reads it for a rate limiter.
	mwText string
}

// middlewareText is the text of the middleware of r and the routers above it.
func (r *goRouter) middlewareText() string {
	var parts []string
	for c := r; c != nil; c = c.parent {
		parts = append(parts, c.mwText)
	}
	return strings.Join(parts, " ")
}

func (r *goRouter) fullPrefix() string {
	var parts []string
	for c := r; c != nil; c = c.parent {
		parts = append([]string{c.prefix}, parts...)
	}
	return goJoin(parts...)
}

// unlinked reports whether r belongs to a router a function returned that no
// caller was found to serve or mount: where it is served, and behind what, is
// out of sight, so its routes are opaque rather than unauthenticated.
func (r *goRouter) unlinked() bool {
	top := r
	for top.parent != nil {
		top = top.parent
	}
	root := top.root
	return root.escaped && !root.linked && root.wrap == "" && !root.exposed && !root.loopback
}

func (r *goRouter) covered() (authn string, opaque bool) {
	for c := r; c != nil; c = c.parent {
		opaque = opaque || c.opaque
		wrap := c.root.wrap
		if c.root.bare {
			wrap = c.root.inner
		}
		for _, s := range []string{wrap, c.root.late, c.inherited, c.late} {
			if authn == "" {
				authn = s
			}
		}
		if c.parent != nil && c.parent.root != c.root && c.root.multiParent {
			break
		}
	}
	return authn, opaque
}

type goFile struct {
	funcNodes  map[int]goFuncNode // by the offset of the body, see goFuncAt
	path, dir  string
	raw        []byte
	code, sans string
	lineStarts []int
	imports    map[string]string
}

type goFunc struct {
	file       *goFile
	name       string
	params     []string
	types      []string
	body       span
	builder    bool // has a router parameter or returns a router
	ambiguous  bool
	paramKinds []goKind
	// recv is a method's receiver type name and recvName the name it is
	// bound to; results is the text of the result list.
	recv, recvName, results string
	takesPath               bool            // see findForwarders
	sets                    map[string]bool // see setsParam
}

type goPkg struct {
	dir     string
	files   []*goFile
	funcs   map[string]*goFunc
	fields  map[string]goKind
	routers map[string]bool // whether each field of a name is a router, once it is asked for
	cached  map[string]*goRouter
	useOn   map[string]bool
	defMux  *goRouter
	memo    map[string]*goRouter
	handled map[*goFunc]bool
	all     []*goFunc
}

// goBodyRef is a handler's body in the file that holds it.
type goBodyRef struct {
	file     *goFile
	from, to int
}

type goRec struct {
	// body is the handler's body; mw the text of the middleware passed with it.
	body                 goBodyRef
	mw                   string
	rt                   *goRouter
	method, rel          string
	place                goPlace
	authn, authz         string // on the route itself
	snapAuthn, snapAuthz string // on its router when it was registered
}

type goIndex struct {
	pkgs map[string]*goPkg
	dirs []string
	recs []goRec
	// See gohelper.go: registrations whose path is unknown, those that wait for a call to
	// tell it (false once one has), and handlers served without a router.
	unreadAt []goPlace
	waiting  map[goPlace]bool
	served   []goServed
	serveds  map[goBodyRef]goServeKind // what each ServeHTTP does, read once
	forwards int
	seen     map[goSeen]bool
}

func newGoFile(p string, raw []byte) *goFile {
	f := &goFile{path: p, dir: dirOfPath(p), raw: raw, code: string(lexctx.MaskNonCode(lexctx.LangGo, raw)), sans: withoutComments(lexctx.LangGo, raw), lineStarts: computeLineStarts(raw), imports: map[string]string{}}
	f.readImports()
	return f
}

var goImportLineRe = regexp.MustCompile(`^\s*(?:([A-Za-z_.]\w*)\s+)?"([^"]+)"`)

func (f *goFile) readImports() {
	add := func(line string) {
		if m := goImportLineRe.FindStringSubmatch(line); m != nil {
			alias := m[1]
			if alias == "" {
				alias = goImportName(m[2])
			}
			if alias != "_" && alias != "." {
				f.imports[alias] = m[2]
			}
		}
	}
	for _, loc := range regexp.MustCompile(`(?m)^import\s*(\()?`).FindAllStringSubmatchIndex(f.code, -1) {
		if loc[2] >= 0 {
			end := matchClose(f.code, loc[2])
			if end < 0 {
				continue
			}
			for _, l := range strings.Split(f.sans[loc[2]+1:end], "\n") {
				add(l)
			}
			continue
		}
		eol := strings.IndexByte(f.sans[loc[1]:], '\n')
		if eol < 0 {
			eol = len(f.sans) - loc[1]
		}
		add(f.sans[loc[1] : loc[1]+eol])
	}
}

func goImportName(p string) string {
	segs := strings.Split(p, "/")
	n := segs[len(segs)-1]
	if goVersionRe.MatchString(n) && len(segs) > 1 {
		n = segs[len(segs)-2]
	}
	return n
}

func goKindOfImport(p string) goKind {
	trim := func(base string) bool {
		if p == base {
			return true
		}
		rest, ok := strings.CutPrefix(p, base+"/")
		return ok && goVersionRe.MatchString(rest)
	}
	switch {
	case p == "net/http":
		return goStd
	case trim("github.com/gin-gonic/gin"):
		return goGin
	case trim("github.com/labstack/echo"):
		return goEcho
	case trim("github.com/go-chi/chi"):
		return goChi
	case trim("github.com/gorilla/mux"):
		return goMux
	}
	return 0
}

// typeKind resolves a type such as `*gin.RouterGroup` to a router kind.
func (f *goFile) typeKind(t string) goKind {
	t = strings.TrimLeft(strings.TrimSpace(t), "*")
	pkg, name, ok := strings.Cut(t, ".")
	if !ok {
		return 0
	}
	k := goKindOfImport(f.imports[pkg])
	if k != 0 && goRouterTypes[k][name] {
		return k
	}
	return 0
}

func newGoIndex(files []*goFile) *goIndex {
	ix := &goIndex{pkgs: map[string]*goPkg{}, waiting: map[goPlace]bool{}, seen: map[goSeen]bool{}}
	for _, f := range files {
		p := ix.pkgs[f.dir]
		if p == nil {
			p = &goPkg{dir: f.dir, funcs: map[string]*goFunc{}, fields: map[string]goKind{}, cached: map[string]*goRouter{}, useOn: map[string]bool{}, memo: map[string]*goRouter{}, handled: map[*goFunc]bool{}}
			ix.pkgs[f.dir] = p
			ix.dirs = append(ix.dirs, f.dir)
		}
		p.files = append(p.files, f)
	}
	sort.Strings(ix.dirs)
	for _, d := range ix.dirs {
		ix.pkgs[d].index()
	}
	return ix
}

func (p *goPkg) index() {
	for _, f := range p.files {
		for _, loc := range goStructRe.FindAllStringIndex(f.code, -1) {
			end := matchClose(f.code, loc[1]-1)
			if end < 0 {
				continue
			}
			for _, m := range goFieldRe.FindAllStringSubmatch(f.sans[loc[1]:end], -1) {
				if k := f.typeKind(m[2]); k != 0 {
					p.fields[m[1]] = k
				}
			}
		}
		for _, m := range regexp.MustCompile(`\.\s*([A-Za-z_]\w*)\s*\.\s*Use\s*\(`).FindAllStringSubmatch(f.code, -1) {
			p.useOn[m[1]] = true
		}
		for _, loc := range goFuncRe.FindAllStringSubmatchIndex(f.code, -1) {
			if fn := p.readFunc(f, loc); fn != nil {
				p.all = append(p.all, fn)
				if _, dup := p.funcs[fn.name]; dup {
					p.funcs[fn.name].ambiguous = true
					continue
				}
				p.funcs[fn.name] = fn
			}
		}
	}
	p.findForwarders()
}

func (p *goPkg) readFunc(f *goFile, loc []int) *goFunc {
	open := loc[1] - 1
	end := matchClose(f.code, open)
	if end < 0 {
		return nil
	}
	i, ok := bodyStart(f.code, end)
	if !ok {
		return nil
	}
	bodyEnd := matchClose(f.code, i)
	if bodyEnd < 0 {
		return nil
	}
	fn := &goFunc{file: f, name: f.code[loc[4]:loc[5]], body: span{i + 1, bodyEnd}, results: strings.TrimSpace(f.code[end+1 : i])}
	if loc[2] >= 0 {
		fn.recv = typeName(f.code[loc[2]:loc[3]])
		if r := strings.Fields(f.code[loc[2]:loc[3]]); len(r) == 2 {
			fn.recvName = r[0]
		}
	}
	fn.params, fn.types = splitParams(f.code, span{open + 1, end}, false)
	for _, t := range fn.types {
		k := f.typeKind(t)
		fn.paramKinds = append(fn.paramKinds, k)
		fn.builder = fn.builder || k != 0
	}
	for _, t := range strings.FieldsFunc(f.code[end+1:i], func(r rune) bool { return r == ',' || r == ' ' || r == '(' || r == ')' || r == '\n' || r == '\t' }) {
		fn.builder = fn.builder || f.typeKind(t) != 0
	}
	return fn
}

// resolve finds the function a call names: a bare name in this package, a
// package-qualified name through an import, or a method by name when it is
// unique in the package.
func (ix *goIndex) resolve(p *goPkg, f *goFile, callee string) (*goFunc, *goPkg) {
	parts := strings.Split(callee, ".")
	switch len(parts) {
	case 1:
		if fn := p.funcs[callee]; fn != nil && !fn.ambiguous {
			return fn, p
		}
	case 2:
		if imp, ok := f.imports[parts[0]]; ok {
			if q := ix.pkgForImport(imp); q != nil {
				if fn := q.funcs[parts[1]]; fn != nil && !fn.ambiguous {
					return fn, q
				}
			}
			return nil, nil
		}
		fallthrough
	default:
		if fn := p.funcs[parts[len(parts)-1]]; fn != nil && !fn.ambiguous {
			return fn, p
		}
	}
	return nil, nil
}

// pkgForImport finds the one scanned directory an import path ends in.
func (ix *goIndex) pkgForImport(imp string) *goPkg {
	segs := strings.Split(imp, "/")
	for k := len(segs); k >= 1; k-- {
		tail := strings.Join(segs[len(segs)-k:], "/")
		var hit *goPkg
		n := 0
		for _, d := range ix.dirs {
			if d == tail || strings.HasSuffix(d, "/"+tail) {
				hit, n = ix.pkgs[d], n+1
			}
		}
		if n == 1 {
			return hit
		}
		if n > 1 {
			return nil
		}
	}
	return nil
}

// goExec interprets one function body.
// goWrap is a variable holding authn(router).
type goWrap struct {
	router *goRouter
	label  string
	// bare: the router the variable holds unwrapped, when it holds one.
	bare *goRouter
}

type goExec struct {
	ix   *goIndex
	pkg  *goPkg
	file *goFile
	vars map[string]*goRouter
	// wrapEvs: every assignment of each local, in source order, with the
	// authentication wrapper it holds if any; gobranch.go reads which of them
	// reach a serve (#1328).
	wrapEvs map[string][]goWrapEv
	// useEvs: authentication a router's Use added inside a block, judged
	// where a route is registered or, for middleware that covers every
	// route, at the end of the body (#1374).
	useEvs map[*goRouter][]goWrapEv
	// callerUse: what the caller's Use inside a block guaranteed for a
	// router it passed in, at the call.
	callerUse func(*goRouter) string
	// handlerVars: every assignment of a local that may hold a handler, in
	// source order, such as h := requireAuth(x), read where the variable is
	// registered (#1250). A read takes the assignment completed before it, so
	// h = uiAuth(h, oidc) reads the earlier h (#1278 review).
	handlerVars map[string][]goLocal
	// nested: the statement being run sits inside a block of the function
	// (an if, else, switch, select or loop body, or a closure).
	nested bool
	// litVars: a local holding a composite literal or new(T), by the
	// literal's type text, so a method called on it has a receiver type.
	litVars map[string]string
	// fn: the function being run, whose parameters and receiver have types.
	fn *goFunc
	// created: the routers this function constructed.
	created map[*goRouter]bool
	ret     *goRouter
	opaque  bool
	depth   int
	// texts are the parameters that a call hands a known text, and site is that call.
	texts map[string]string
	site  *goSite
	// serving is shared with the closures in the function. told is what evidenceOf found out
	// about the arguments of the call that is being followed.
	serving *goServing
	told    map[span]goEvidence
}

// goServing are the listeners a function opens on this machine, and where, and how many
// servers written out in it were looked at.
type goServing struct {
	listeners map[string]int
	servers   int
}

func (e *goExec) serves() *goServing {
	if e.serving == nil {
		e.serving = &goServing{}
	}
	return e.serving
}

// goLocal is one assignment of a handler local. held is false when the value
// is not something followHandler can follow (a literal, a parameter's copy);
// opaque marks a reassignment inside a nested block, after which the reader
// cannot say which value reaches a later read: the wrapper it carries may or
// may not apply.
type goLocal struct {
	rhs    span
	end    int
	held   bool
	opaque bool
}

// holdLocal records an assignment of name ending at end.
func (e *goExec) holdLocal(name string, rhs span, end int, held, rebind bool) {
	if e.handlerVars == nil {
		e.handlerVars = map[string][]goLocal{}
	}
	e.handlerVars[name] = append(e.handlerVars[name], goLocal{rhs: rhs, end: end, held: held, opaque: rebind && e.nested})
}

// localAt is the assignment of name a read at pos sees: the last one
// completed before pos. opaque reports a value the reader cannot pin down.
func (e *goExec) localAt(name string, pos int) (rhs span, held, opaque bool) {
	vs := e.handlerVars[name]
	for i := len(vs) - 1; i >= 0; i-- {
		if vs[i].end <= pos {
			return vs[i].rhs, vs[i].held && !vs[i].opaque, vs[i].opaque
		}
	}
	return span{}, false, false
}

func (ix *goIndex) run() {
	for _, d := range ix.dirs {
		p := ix.pkgs[d]
		for _, fn := range p.all {
			if !fn.builder {
				ix.runFunc(p, fn, nil, false, 0, nil, nil, nil)
			}
		}
	}
	for _, d := range ix.dirs {
		p := ix.pkgs[d]
		for _, fn := range p.all {
			if !p.handled[fn] {
				ix.runFunc(p, fn, nil, true, 0, nil, nil, nil)
			}
		}
	}
}

func (ix *goIndex) runFunc(p *goPkg, fn *goFunc, args []*goRouter, opaque bool, depth int, caller func(*goRouter) string, site *goSite, texts map[string]string) *goRouter {
	key := fn.file.path + ":" + strconv.Itoa(fn.body.start)
	for _, a := range args {
		key += "|" + ptrKey(a)
	}
	if site != nil {
		for _, name := range fn.params {
			text, ok := texts[name]
			key += "|" + strconv.FormatBool(ok) + strconv.Quote(text)
		}
		if fn.builder || strings.Contains(key, "|false") { // each one is a router, or a place, of its own
			for x := site; x != nil; x = x.caller.site { // the same line can run for several calls
				key += "|" + x.caller.file.path + ":" + strconv.Itoa(x.start)
			}
		}
	}
	if r, done := p.memo[key]; done {
		return r
	}
	p.memo[key] = nil
	p.handled[fn] = true
	if depth > 8 {
		return nil
	}
	e := newGoExec(ix, p, fn, args, opaque, depth, caller)
	e.site, e.texts = site, texts
	e.region(fn.body.start, fn.body.end)
	e.finish()
	p.memo[key] = e.ret
	return e.ret
}

// finish judges what only counts at the end of a function: srv.Handler = auth(mux) serves
// what the field holds when the function is done with it (#1328).
func (e *goExec) finish() {
	end := e.fn.body.end - 1
	for _, name := range slices.Sorted(maps.Keys(e.wrapEvs)) { // the first label stays
		if strings.HasSuffix(name, ".Handler") {
			e.serveWrapped(name, end)
		}
	}
	e.judgeLateUses(end)
}

// newGoExec prepares to run fn with the caller's routers bound to its parameters.
func newGoExec(ix *goIndex, p *goPkg, fn *goFunc, args []*goRouter, opaque bool, depth int, caller func(*goRouter) string) *goExec {
	e := &goExec{ix: ix, pkg: p, file: fn.file, fn: fn, vars: map[string]*goRouter{}, wrapEvs: map[string][]goWrapEv{}, useEvs: map[*goRouter][]goWrapEv{}, callerUse: caller, opaque: opaque, depth: depth}
	for i, name := range fn.params {
		k := fn.paramKinds[i]
		if k == 0 || name == "" {
			continue
		}
		if i < len(args) && args[i] != nil {
			e.vars[name] = args[i]
		} else {
			e.vars[name] = &goRouter{kind: k, root: &goRoot{}, opaque: true}
		}
	}
	return e
}

func ptrKey(r *goRouter) string { return fmt.Sprintf("%p", r) }

func (e *goExec) region(from, to int) {
	depth, at := 0, from
	for _, s := range splitStatements(e.file.code, from, to, true) {
		for ; at < s.start; at++ {
			switch e.file.sans[at] {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		outer := e.nested
		e.nested = outer || depth > 0
		e.statement(s)
		e.nested = outer
	}
}

func (e *goExec) statement(s span) {
	code := e.file.code
	for {
		loc := goNotCallRe.FindStringIndex(code[s.start:s.end])
		if loc == nil || strings.HasPrefix(code[s.start:s.end], "return") {
			break
		}
		s.start += loc[1]
	}
	if s.end <= s.start {
		return
	}
	e.bindListeners(s) // also in return http.Serve(ln, h)
	if rest, ok := strings.CutPrefix(code[s.start:s.end], "return"); ok && (rest == "" || !isIdentByte(rest[0])) {
		for _, c := range findCalls(code, s) {
			e.forward(c)
		}
		if args := splitArgs(code, s.start+len("return"), s.end); len(args) > 0 && e.ret == nil {
			r := e.eval(args[0])
			if r == nil {
				// return securityHeaders(mux): the router this function
				// built, behind whatever wraps it (#1250).
				var label string
				if r, label = e.builtUnder(args[0]); r != nil && label != "" {
					e.serve(r, label)
					r.root.inner = firstNonEmpty(r.root.inner, label)
				}
			}
			if r != nil {
				e.ret = r
				if e.created[r] {
					r.root.escaped = true
				}
			}
		}
		return
	}
	text := code[s.start:s.end]
	if m := goAssignRe.FindStringSubmatchIndex(text); m != nil {
		name := strings.Join(strings.Fields(text[m[2]:m[3]]), "")
		e.assign(name, trimSpan(code, span{s.start + m[5], s.end}), text[m[4]:m[5]] == "=")
		return
	}
	if m := goCompoundRe.FindStringSubmatchIndex(text); m != nil {
		delete(e.texts, text[m[2]:m[3]]) // path += "/x"
	}
	if m := goMultiAssignRe.FindStringSubmatchIndex(text); m != nil {
		for _, name := range goName.FindAllString(text[:m[1]], -1) {
			delete(e.texts, name)
		}
		// srv, err := daemon.New(...): the first result is the value a
		// later srv.Handler() is called on (#1278).
		e.holdFirstResult(text[m[2]:m[3]], trimSpan(code, span{s.start + m[1], s.end}), !strings.HasSuffix(text[:m[1]], ":="))
	}
	if segs, ok := parseChain(code, s); ok && segs[len(segs)-1].call {
		if e.chainStatement(segs, s) {
			return
		}
	}
	e.scanCalls(s, false)
}

// assign runs name := rhs, or name = rhs when rebind.
func (e *goExec) assign(name string, rhs span, rebind bool) {
	e.setText(name, rhs)
	if r := e.eval(rhs); r != nil {
		e.vars[name] = r
		e.wrapEvs[name] = append(e.wrapEvs[name], goWrapEv{at: rhs.end, w: goWrap{bare: r}, decl: !rebind})
		return
	}
	delete(e.vars, name)
	delete(e.litVars, name)
	if t, ok := literalType(e.file.code, rhs); ok {
		if e.litVars == nil {
			e.litVars = map[string]string{}
		}
		e.litVars[name] = t
	}
	segs, ok := parseChain(e.file.code, rhs)
	e.holdLocal(name, rhs, rhs.end, ok && segs[len(segs)-1].call, rebind)
	_, label, r := e.wrapOf(rhs)
	// handler = logging(handler) keeps what handler held under another
	// wrapper (#1374).
	keep := r == nil && rebind && ok && segs[len(segs)-1].call && wrapsItself(e.file.code, segs[len(segs)-1], name)
	e.wrapEvs[name] = append(e.wrapEvs[name], goWrapEv{at: rhs.end, w: goWrap{router: r, label: label}, decl: !rebind, keep: keep})
	// srv.Handler = auth(mux) serves what it holds; inside a branch, whether
	// that is the wrapper is decided at the end of the body (#1328).
	e.scanCalls(rhs, strings.HasSuffix(name, ".Handler") && !e.nested)
}

// wrapOf recognises an authentication-named call whose argument is a router.
func (e *goExec) wrapOf(s span) (callee, label string, r *goRouter) {
	segs, ok := parseChain(e.file.code, s)
	if !ok || !segs[len(segs)-1].call {
		return "", "", nil
	}
	last := segs[len(segs)-1]
	var names []string
	for _, sg := range segs {
		names = append(names, sg.name)
	}
	callee = strings.Join(names, ".")
	if fn, _ := e.ix.resolve(e.pkg, e.file, callee); fn != nil && fn.builder {
		return "", "", nil
	}
	authn, _ := goMiddlewareClass(callee)
	if !authn {
		return "", "", nil
	}
	for _, a := range splitArgs(e.file.code, last.args.start, last.args.end) {
		if rt := e.eval(a); rt != nil {
			return callee, compact(e.file.sans[s.start:s.end]), rt
		}
	}
	return "", "", nil
}

// eval resolves an expression to the router it denotes.
func (e *goExec) eval(s span) *goRouter {
	s = trimSpan(e.file.code, s)
	for s.end > s.start && (e.file.code[s.start] == '&' || e.file.code[s.start] == '*') {
		s.start++
	}
	segs, ok := parseChain(e.file.code, s)
	if !ok {
		return nil
	}
	return e.evalSegs(segs)
}

func (e *goExec) lookup(name string) *goRouter {
	if r := e.vars[name]; r != nil {
		return r
	}
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return nil
	}
	field := name[i+1:]
	k, ok := e.pkg.fields[field]
	if !ok {
		return nil
	}
	if r := e.pkg.cached[field]; r != nil {
		return r
	}
	r := &goRouter{kind: k, root: &goRoot{}, engine: true, opaque: e.pkg.useOn[field]}
	e.pkg.cached[field] = r
	return r
}

func (e *goExec) evalSegs(segs []seg) *goRouter {
	n := 0
	for n < len(segs) && !segs[n].call {
		n++
	}
	var cur *goRouter
	idx := n
	names := make([]string, 0, n)
	for _, sg := range segs[:n] {
		names = append(names, sg.name)
	}
	base := strings.Join(names, ".")
	switch {
	case n == 0:
		cur = e.callFunc(segs[0].name, segs[0])
		idx = 1
	case n == len(segs) && n == 2 && goKindOfImport(e.file.imports[names[0]]) == goStd && names[1] == "DefaultServeMux":
		return e.defaultMux()
	case e.file.imports[names[0]] != "" && n == 1 && idx < len(segs):
		cur = e.qualified(names[0], segs[idx])
		idx++
	default:
		cur = e.lookup(base)
	}
	for ; cur != nil && idx < len(segs); idx++ {
		if cur.kind == goMux && segs[idx].call && segs[idx].name == "PathPrefix" {
			cur, idx = e.muxSubrouter(cur, segs, idx)
			continue
		}
		cur = e.derive(cur, segs[idx])
	}
	return cur
}

func (e *goExec) defaultMux() *goRouter {
	if e.pkg.defMux == nil {
		e.pkg.defMux = &goRouter{kind: goStd, root: &goRoot{}, engine: true}
	}
	return e.pkg.defMux
}

func (e *goExec) newRoot(k goKind) *goRouter {
	r := &goRouter{kind: k, root: &goRoot{}, engine: true, opaque: e.opaque}
	if e.created == nil {
		e.created = map[*goRouter]bool{}
	}
	e.created[r] = true
	return r
}

// qualified evaluates pkg.Func(...): a router constructor, or a function of a scanned package.
func (e *goExec) qualified(alias string, sg seg) *goRouter {
	switch k, name := goKindOfImport(e.file.imports[alias]), sg.name; {
	case k == goGin && (name == "Default" || name == "New"), k == goEcho && name == "New",
		k == goChi && (name == "NewRouter" || name == "NewMux"), k == goStd && name == "NewServeMux",
		k == goMux && name == "NewRouter":
		return e.newRoot(k)
	}
	return e.callFunc(alias+"."+sg.name, sg)
}

// callFunc runs a scanned function that builds or receives routers, and returns the router it returns.
func (e *goExec) callFunc(callee string, sg seg) *goRouter {
	fn, p := e.ix.resolve(e.pkg, e.file, callee)
	if fn == nil || !fn.builder || e.depth >= 8 {
		return nil
	}
	r := e.run(p, fn, sg.args, sg.start)
	if r != nil {
		// The caller holds the router now: what it does with it is read there.
		r.root.linked = true
	}
	return r
}

func (e *goExec) argRouters(fn *goFunc, args span) []*goRouter {
	var out []*goRouter
	for i, a := range splitArgs(e.file.code, args.start, args.end) {
		var r *goRouter
		if i < len(fn.paramKinds) && fn.paramKinds[i] != 0 {
			r = e.eval(a)
		}
		out = append(out, r)
	}
	return out
}

// derive applies a call that yields a router: Group, With and the Use that returns its receiver.
func (e *goExec) derive(r *goRouter, sg seg) *goRouter {
	if !sg.call {
		return nil
	}
	args := splitArgs(e.file.code, sg.args.start, sg.args.end)
	switch sg.name {
	case "Group":
		return e.group(r, args, sg.args.start)
	case "With":
		c := *r
		c.engine = false
		c.authn = firstNonEmpty(c.authn, e.useOf(r, sg.args.start))
		e.applyMiddleware(&c, args)
		return &c
	case "Use":
		e.use(r, args, sg.args.start)
		return r
	}
	return nil
}

func (e *goExec) group(r *goRouter, args []span, at int) *goRouter {
	// A group carries what every path to it added with Use (#1374).
	c := &goRouter{kind: r.kind, root: r.root, parent: r, authn: firstNonEmpty(r.authn, e.useOf(r, at)), authz: r.authz, opaque: r.opaque}
	switch r.kind {
	case goGin, goEcho:
		if len(args) == 0 {
			return nil
		}
		p, ok := e.literal(args[0])
		if !ok {
			c.opaque = true
		}
		c.prefix = p
		e.applyMiddleware(c, args[1:])
	case goChi:
		if len(args) > 0 {
			return nil
		}
	default:
		return nil
	}
	return c
}

func (e *goExec) literal(s span) (string, bool) {
	return e.text(s)
}

func (e *goExec) use(r *goRouter, args []span, at int) {
	if e.nested {
		e.useInBlock(r, args, at)
		return
	}
	if r.kind == goMux {
		e.noteMiddleware(r, args)
		for _, a := range args {
			if authn, _ := e.mwEvidence(a); authn != "" && r.late == "" {
				r.late = authn
			}
		}
		return
	}
	if r.kind == goEcho && r.engine {
		e.noteMiddleware(r, args)
		for _, a := range args {
			if authn, _ := e.mwEvidence(a); authn != "" && r.root.late == "" {
				r.root.late = authn
			}
		}
		return
	}
	e.applyMiddleware(r, args)
}

// noteMiddleware keeps the text of middleware passed to r.
func (e *goExec) noteMiddleware(r *goRouter, args []span) {
	for _, a := range args {
		r.mwText += " " + e.file.sans[a.start:a.end]
	}
}

func (e *goExec) applyMiddleware(r *goRouter, args []span) {
	e.noteMiddleware(r, args)
	for _, a := range args {
		authn, authz := e.mwEvidence(a)
		if r.authn == "" {
			r.authn = authn
		}
		if r.authz == "" {
			r.authz = authz
		}
	}
}

// goOptionalCallRe: a middleware called with the single literal false. Such a
// constructor takes a switch (`AuthMiddleware(auto401 bool)`), and false is
// the value that lets an unauthenticated request through, so it is no evidence.
var goOptionalCallRe = regexp.MustCompile(`^[\w.]+\s*\(\s*false\s*\)$`)

// enforcingImport: the middleware comes from a package whose every middleware
// rejects an unauthenticated request (echo-jwt). Packages that only decode a
// token (chi's jwtauth.Verifier) are judged by the name alone.
func (e *goExec) enforcingImport(callee string) bool {
	pkg, _, ok := strings.Cut(callee, ".")
	return ok && strings.HasPrefix(e.file.imports[pkg], "github.com/labstack/echo-jwt")
}

// goMiddlewareClass judges a middleware by its name.
func goMiddlewareClass(name string) (authn, authz bool) {
	if notAccessControlRe.MatchString(name) {
		return false, false
	}
	if loggedRe.MatchString(name) && !loggedInRe.MatchString(name) {
		name = loggedRe.ReplaceAllString(name, "Log") // "Logged" logs; only "LoggedIn" authenticates
	}
	return authnName(acronymBoundary.ReplaceAllString(name, "$1 $2")), authzMWRe.MatchString(name)
}

// acronymBoundary splits "JWTAuth" into "JWT Auth", which authnName reads as two words.
var (
	loggedRe   = regexp.MustCompile(`(?i)logged`)
	loggedInRe = regexp.MustCompile(`(?i)logged[_ -]?in`)
)

var acronymBoundary = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`)

// mwEvidence reads one middleware expression: a name, a call, or a function literal.
func (e *goExec) mwEvidence(a span) (authn, authz string) {
	a = trimSpan(e.file.code, a)
	text := e.file.sans[a.start:a.end]
	if strings.HasPrefix(text, "func") {
		if goInlineAuthRe.MatchString(text) {
			return inlineAuthLabel, ""
		}
		return "", ""
	}
	if inner, ok := strings.CutPrefix(text, "mux.MiddlewareFunc("); ok && strings.HasSuffix(inner, ")") {
		text = strings.TrimSpace(strings.TrimSuffix(inner, ")")) // the conversion adds nothing: the function inside is the middleware
	}
	name := text
	if i := strings.IndexByte(name, '('); i >= 0 {
		name = name[:i]
	}
	if goOptionalCallRe.MatchString(text) {
		return "", "" // AuthMiddleware(false): the flag that makes it let anonymous callers through
	}
	n, z := goMiddlewareClass(strings.TrimSpace(name))
	if !n && e.enforcingImport(strings.TrimSpace(name)) {
		n = true
	}
	if n {
		authn = compact(text)
	}
	if z {
		authz = compact(text)
	}
	return authn, authz
}

// handlerEvidence reads a handler argument: a wrapping call such as
// requireAuth(h) is middleware; a function literal or a function of the
// scanned tree is judged by what it does with the caller.
func (e *goExec) handlerEvidence(a span) (authn, authz, body string, ref goBodyRef) {
	a = trimSpan(e.file.code, a)
	for depth := 0; depth < 4; depth++ {
		text := e.file.sans[a.start:a.end]
		if strings.HasPrefix(text, "func") {
			if goInlineAuthRe.MatchString(text) {
				authn = firstNonEmpty(authn, inlineAuthLabel)
			}
			return authn, authz, text, goBodyRef{e.file, a.start, a.end}
		}
		segs, ok := parseChain(e.file.code, a)
		if !ok {
			return authn, authz, "", ref
		}
		last := segs[len(segs)-1]
		var names []string
		for _, sg := range segs {
			names = append(names, sg.name)
		}
		callee := strings.Join(names, ".")
		if !last.call {
			if len(segs) == 1 {
				v, held, opaque := e.localAt(callee, a.start)
				if opaque {
					return authn, authz, "", ref
				}
				if held {
					a = v
					continue
				}
			}
			if fn, _ := e.ix.resolve(e.pkg, e.file, callee); fn != nil {
				body = fn.file.sans[fn.body.start:fn.body.end]
				ref = goBodyRef{fn.file, fn.body.start, fn.body.end}
				if goInlineAuthRe.MatchString(body) {
					authn = firstNonEmpty(authn, inlineAuthLabel)
				}
			}
			return authn, authz, body, ref
		}
		n, z := goMiddlewareClass(callee)
		if n {
			authn = firstNonEmpty(authn, compact(e.file.sans[a.start:a.end]))
		}
		if !n && !z {
			// A constructor of the scanned tree that returns the handler, such
			// as git.WebhookHandler(secret, tick): its body is the handler's,
			// and a check it makes is the route's (#1250).
			if fn, _ := e.ix.resolve(e.pkg, e.file, callee); fn != nil && !fn.builder {
				cbody := fn.file.sans[fn.body.start:fn.body.end]
				if goInlineAuthRe.MatchString(cbody) || genericVerifyRe.MatchString(cbody) {
					authn = firstNonEmpty(authn, inlineAuthLabel)
				}
				return authn, authz, cbody, goBodyRef{fn.file, fn.body.start, fn.body.end}
			}
		}
		if z {
			authz = firstNonEmpty(authz, compact(e.file.sans[a.start:a.end]))
		}
		inner := splitArgs(e.file.code, last.args.start, last.args.end)
		if len(inner) == 0 {
			return authn, authz, "", ref
		}
		a = inner[0]
	}
	return authn, authz, "", ref
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// chainStatement handles `receiver.Action(args)`; false when the receiver is no router.
func (e *goExec) chainStatement(segs []seg, s span) bool {
	if e.muxChain(segs) {
		return true
	}
	last := segs[len(segs)-1]
	var rt *goRouter
	if len(segs) == 2 && !segs[0].call && goKindOfImport(e.file.imports[segs[0].name]) == goStd && (last.name == "Handle" || last.name == "HandleFunc") {
		rt = e.defaultMux()
	} else if len(segs) > 1 {
		rt = e.evalSegs(segs[:len(segs)-1])
	}
	if rt == nil {
		return false
	}
	e.action(rt, last)
	return true
}

func (e *goExec) action(rt *goRouter, sg seg) {
	args := splitArgs(e.file.code, sg.args.start, sg.args.end)
	switch name := sg.name; {
	case name == "Use":
		e.use(rt, args, sg.args.start)
	case name == "Group" && rt.kind == goChi && len(args) == 1:
		e.closure(rt, args[0], nil)
	case name == "Route" && rt.kind == goChi && len(args) == 2:
		e.closure(rt, args[1], &args[0])
	case name == "Mount" && rt.kind == goChi && len(args) == 2:
		e.mount(rt, args)
	case name == "Handle" && rt.kind == goStd && len(args) == 2:
		e.linkMount(rt, args[1])
		e.register(rt, sg, args)
	default:
		e.register(rt, sg, args)
	}
}

// closure runs `func(r chi.Router) { ... }` against a router derived from rt.
func (e *goExec) closure(rt *goRouter, lit span, prefix *span) {
	code := e.file.code
	lit = trimSpan(code, lit)
	if !strings.HasPrefix(code[lit.start:lit.end], "func") {
		return
	}
	open := strings.IndexByte(code[lit.start:lit.end], '(')
	if open < 0 {
		return
	}
	pend := matchClose(code, lit.start+open)
	if pend < 0 {
		return
	}
	body := strings.IndexByte(code[pend:lit.end], '{')
	if body < 0 {
		return
	}
	bend := matchClose(code, pend+body)
	if bend < 0 {
		return
	}
	child := &goRouter{kind: rt.kind, root: rt.root, parent: rt, authn: firstNonEmpty(rt.authn, e.useOf(rt, lit.start)), authz: rt.authz, opaque: rt.opaque}
	if prefix != nil {
		p, ok := e.literal(*prefix)
		child.prefix, child.opaque = p, child.opaque || !ok
	}
	names, _ := splitParams(code, span{lit.start + open + 1, pend}, false)
	sub := &goExec{ix: e.ix, pkg: e.pkg, file: e.file, fn: e.fn, texts: maps.Clone(e.texts), site: e.site, serving: e.serves(), vars: map[string]*goRouter{}, wrapEvs: e.wrapEvs, useEvs: e.useEvs, callerUse: e.callerUse, opaque: e.opaque, depth: e.depth}
	for k, v := range e.vars {
		sub.vars[k] = v
	}
	if len(names) > 0 && names[0] != "" {
		sub.vars[names[0]] = child
	}
	sub.region(pend+body+1, bend)
}

func (e *goExec) mount(rt *goRouter, args []span) {
	p, ok := e.literal(args[0])
	if !ok {
		return
	}
	sub := e.eval(args[1])
	if sub == nil || sub.parent != nil || sub == rt {
		return
	}
	sub.parent, sub.prefix, sub.inherited = rt, p, rt.authn
}

// register records a route registration call.
func (e *goExec) register(rt *goRouter, sg seg, args []span) {
	method, pathArg, handlers, ok := e.registration(rt, sg.name, args)
	if !ok {
		return
	}
	pat, lit := e.literal(pathArg)
	line := lineAt(e.file.lineStarts, sg.start)
	if !lit {
		e.unread(pathArg, line)
		return
	}
	if rt.kind == goStd {
		method, pat, ok = goStdPattern(pat)
		if !ok {
			return
		}
	}
	e.record(rt, method, pat, line, sg.start, handlers, e.site != nil && e.handed(span{sg.args.start, pathArg.end}))
}

// record files one registration with the evidence of its middleware and handler.
func (e *goExec) record(rt *goRouter, method, pat string, line, at int, handlers goHandlers, handed bool) {
	place := goPlace{e.file.path, line}
	if handed {
		e.followed(line)
		place = e.place(line)
	}
	if e.site != nil {
		// The same one again for every call of the function, unless the call gives it its path.
		seen := goSeen{rt, method, pat, place}
		if e.ix.seen[seen] {
			return
		}
		if len(e.ix.seen) >= maxForwards { // too many of them
			e.ix.unreadAt = append(e.ix.unreadAt, place)
			return
		}
		e.ix.seen[seen] = true
	}
	rec := goRec{rt: rt, method: method, rel: pat, place: place, snapAuthn: rt.authn, snapAuthz: rt.authz}
	if rec.snapAuthn == "" && !lateUse(rt) {
		rec.snapAuthn = e.useOf(rt, at)
	}
	for _, h := range handlers.mw {
		n, z := e.mwEvidence(h)
		rec.authn, rec.authz = firstNonEmpty(rec.authn, n), firstNonEmpty(rec.authz, z)
		rec.mw += " " + e.file.sans[h.start:h.end]
	}
	for _, h := range handlers.handler {
		n, z, ref := e.evidenceOf(h)
		rec.authn, rec.authz = firstNonEmpty(rec.authn, n), firstNonEmpty(rec.authz, z)
		if rec.body.file == nil {
			rec.body = ref
		}
	}
	e.ix.recs = append(e.ix.recs, rec)
}

type goHandlers struct{ mw, handler []span }

// registration maps a call on a router to (verb, path argument, handler arguments).
func (e *goExec) registration(rt *goRouter, name string, args []span) (method string, path span, h goHandlers, ok bool) {
	pick := func(m string, i int) (string, span, goHandlers, bool) {
		if len(args) <= i {
			return "", span{}, goHandlers{}, false
		}
		return m, args[i], e.split(rt.kind, args[i+1:]), true
	}
	switch rt.kind {
	case goGin, goEcho:
		if v, isVerb := goVerbs[name]; isVerb {
			return pick(v, 0)
		}
		switch name {
		case "Any":
			return pick("ALL", 0)
		case "Handle", "Add":
			if len(args) < 3 {
				return "", span{}, goHandlers{}, false
			}
			m, lit := e.literal(args[0])
			if !lit {
				return "", span{}, goHandlers{}, false
			}
			return pick(strings.ToUpper(m), 1)
		}
	case goChi:
		if v, isVerb := goVerbs[strings.ToUpper(name)]; isVerb && name == strings.ToUpper(name[:1])+strings.ToLower(name[1:]) {
			return pick(v, 0)
		}
		switch name {
		case "Handle", "HandleFunc":
			return pick("ALL", 0)
		case "Method", "MethodFunc":
			if len(args) < 3 {
				return "", span{}, goHandlers{}, false
			}
			m, lit := e.literal(args[0])
			if !lit {
				return "", span{}, goHandlers{}, false
			}
			return pick(strings.ToUpper(m), 1)
		}
	case goStd:
		if name == "Handle" || name == "HandleFunc" {
			return pick("ALL", 0)
		}
	}
	return "", span{}, goHandlers{}, false
}

// split separates a registration's trailing arguments into middleware and handler.
func (e *goExec) split(k goKind, rest []span) goHandlers {
	switch {
	case len(rest) == 0:
		return goHandlers{}
	case k == goEcho:
		return goHandlers{handler: rest[:1], mw: rest[1:]}
	case k == goGin:
		return goHandlers{mw: rest[:len(rest)-1], handler: rest[len(rest)-1:]}
	}
	return goHandlers{handler: rest[:1]}
}

// goStdPattern reads a ServeMux pattern: "[METHOD ][HOST]/path".
func goStdPattern(p string) (method, pat string, ok bool) {
	method = "ALL"
	p = strings.TrimSpace(p)
	if m, rest, found := strings.Cut(p, " "); found {
		if _, verb := goVerbs[m]; !verb {
			return "", "", false
		}
		method, p = m, strings.TrimSpace(rest)
	}
	if !strings.HasPrefix(p, "/") {
		return "", "", false // a host-qualified pattern
	}
	return method, p, true
}

// scanCalls looks for calls that pass a router to a scanned function, and for
// authentication that wraps a router before it is served.
func (e *goExec) scanCalls(s span, served bool) {
	code := e.file.code
	served = served || goHandlerCtx.MatchString(code[s.start:s.end])
	for _, c := range findCalls(code, s) {
		e.forward(c)
		if i := strings.LastIndexByte(c.callee, '.'); i > 0 && e.lookup(c.callee[:i]) != nil {
			continue
		}
		if fn, p := e.ix.resolve(e.pkg, e.file, c.callee); fn != nil && fn.builder && e.depth < 8 {
			e.run(p, fn, c.args, c.start)
			continue
		}
		if served && goServeCall.MatchString(c.callee) {
			// http.ListenAndServe(addr, mux): served bare here, the router is
			// reachable without what wraps it elsewhere (#1374).
			for _, a := range splitArgs(code, c.args.start, c.args.end) {
				e.serveBare(strings.TrimSpace(code[a.start:a.end]), c.start)
			}
		}
		if served {
			if _, label, r := e.wrapOf(span{c.start, c.args.end + 1}); r != nil {
				e.serve(r, label)
			} else if r, label := e.followHandler(span{c.start, c.args.end + 1}); r != nil {
				// Handler: srv.Handler(), or auth(srv.Handler()): a router a
				// function returned, served here (#1250).
				e.reach(r, label, nil)
			}
		}
	}
	if served {
		for _, name := range slices.Sorted(maps.Keys(e.wrapEvs)) { // the first label stays
			if hasWord(code[s.start:s.end], name) {
				e.serveWrapped(name, s.start)
			}
		}
	}
}

// serve records that a router is only reachable through authentication.
func (e *goExec) serve(r *goRouter, label string) {
	if r.root.wrap == "" {
		r.root.wrap = label
	}
}

// goServeKind says whether a ServeHTTP only calls another one, and whether it checks who asks.
type goServeKind struct{ handsOn, checks bool }

// goServedAs is what the report says of a handler that is served.
type goServedAs struct {
	place      goPlace
	typ, authn string
	loopback   bool
}

// exposed says how open a route is, for comparison: to everyone first, then by its checks.
func exposed(loopback bool, authn, authz string, guardUnseen bool) int {
	open := 0
	if !loopback {
		open += 8
	}
	if authn == "" {
		open += 4
	}
	if authz == "" {
		open += 2
	}
	if !guardUnseen {
		open++
	}
	return open
}

// routes turns the recorded registrations into the route table.
func (ix *goIndex) routes() ([]Route, []routeView) {
	var routes []Route
	var views []routeView
	seen := map[string]int{}
	for _, rec := range ix.recs {
		cov, opaque := rec.rt.covered()
		opaque = opaque || rec.rt.unlinked()
		authn := firstNonEmpty(firstNonEmpty(rec.authn, rec.snapAuthn), cov)
		authz := firstNonEmpty(rec.authz, rec.snapAuthz)
		p := goJoin(rec.rt.fullPrefix(), rec.rel)
		if strings.HasSuffix(rec.rel, "/") && p != "/" {
			p += "/"
		}
		key := rec.place.file + ":" + strconv.Itoa(rec.place.line) + " " + rec.method + " " + p
		root := rec.rt.root
		loopback := root.loopback && !root.exposed
		at, again := seen[key]
		if again && exposed(loopback, authn, authz, opaque) <= exposed(routes[at].Loopback, routes[at].Authn, routes[at].Authz, views[at].guardUnseen) {
			continue
		}
		reader := ReaderGo
		if rec.rt.kind == goMux {
			reader = ReaderGorillaMux
		}
		rt := Route{Method: rec.method, Path: p, FilePath: rec.place.file, Line: rec.place.line, Authn: authn, Authz: authz, Reader: reader,
			AuthnUnseen: opaque && authn == ""}
		rt.Loopback = loopback
		view := routeView{route: rt, guardUnseen: opaque, loopbackOnly: rt.Loopback, framework: "go",
			extraText:      rec.mw + " " + rec.rt.middlewareText(),
			resolveCallees: func() (string, []siteRef) { return ix.handlerCallees(rec.body) },
			signed:         func() bool { return ix.signed(rec.body) }}
		if again {
			// A function that builds routers registers it on each: the one that is open to more counts.
			routes[at], views[at] = rt, view
			continue
		}
		seen[key] = len(routes)
		routes, views = append(routes, rt), append(views, view)
	}
	listed := map[goServedAs]bool{}
	for _, h := range ix.served {
		as := goServedAs{h.place, h.typ, h.authn, h.loopback}
		if listed[as] {
			continue // the function ran for another call
		}
		listed[as] = true
		rt := Route{Method: "ALL", Path: "/", FilePath: h.place.file, Line: h.place.line, Authn: h.authn, Reader: ReaderGo,
			Handler: h.typ, Loopback: h.loopback, AuthnUnseen: h.authn == ""}
		routes = append(routes, rt)
		views = append(views, routeView{route: rt, guardUnseen: true, loopbackOnly: h.loopback, framework: "go",
			resolveCallees: func() (string, []siteRef) { return ix.handlerCallees(h.body) }})
	}
	return routes, views
}

// handlerCallees reads a handler's own body and the functions it calls: a
// function or method of the package called by name, or of a scanned package it
// imports; and, one level further, the functions those call in their own file.
// It returns their text, for attempt limiting, and the password checks in them.
func (ix *goIndex) handlerCallees(ref goBodyRef) (string, []siteRef) {
	if ref.file == nil {
		return "", nil
	}
	own := codeBody{path: ref.file.path, sans: ref.file.sans, lineStarts: ref.file.lineStarts, from: ref.from, to: ref.to}
	files := map[string]*goFile{ref.file.path: ref.file}
	return readHops(own, func(b codeBody, hop int) []codeBody {
		f := files[b.path]
		if f == nil {
			return nil
		}
		var out []codeBody
		seen := map[*goFunc]bool{}
		for _, c := range findCalls(f.code, span{b.from, b.to}) {
			fn, _ := ix.resolve(ix.pkgs[f.dir], f, c.callee)
			if fn == nil || seen[fn] || (hop > 1 && fn.file != f) {
				continue
			}
			seen[fn] = true
			files[fn.file.path] = fn.file
			out = append(out, codeBody{path: fn.file.path, sans: fn.file.sans, lineStarts: fn.file.lineStarts, from: fn.body.start, to: fn.body.end})
			if len(out) >= maxCallees {
				break
			}
		}
		return out
	})
}

// bodyStart finds the `{` of a function's body after its parameter list, which
// ends at paramsEnd. Result types may hold braces (`struct{}`, `interface{}`),
// and a declaration without a body ends at its line.
func bodyStart(code string, paramsEnd int) (int, bool) {
	depth := 0
	for i := paramsEnd + 1; i < len(code); i++ {
		switch c := code[i]; {
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case c == '\n' && depth == 0 && strings.TrimSpace(code[paramsEnd+1:i]) == "":
			return 0, false
		case c == '{' && depth == 0:
			w := strings.TrimSpace(code[paramsEnd+1 : i])
			if !strings.HasSuffix(w, "interface") && !strings.HasSuffix(w, "struct") {
				return i, true
			}
			c2 := matchClose(code, i)
			if c2 < 0 {
				return 0, false
			}
			i = c2
		}
	}
	return 0, false
}

// linkMount follows the handler a net/http Handle mounts back to a router a
// function of the scanned tree built and returned (#1250):
//
//	uiHandler := uiAuth(ui.New().Handler(), oidc)
//	top.Handle("/ui/", uiHandler)
//
// Authentication-named calls on the way are the router's wrapper, as if it
// were served behind them; the router then hangs under rt, so whatever covers
// rt covers it too. Patterns of a net/http mux are full paths, so no prefix
// is added. A handler that leads to no such router changes nothing.
func (e *goExec) linkMount(rt *goRouter, h span) {
	if r, label := e.followHandler(h); r != nil && r != rt {
		e.reach(r, label, rt)
	}
}

// reach records that a caller serves (parent nil) or mounts under parent a
// router a function returned, behind label when an authentication-named
// wrapper is on the way. A router reached more than once is covered only by
// what covers every path to it (#1278 review): one bare mount voids the
// wrappers of the others, and a second place it hangs from voids what the
// first parent contributes.
func (e *goExec) reach(r *goRouter, label string, parent *goRouter) {
	root := r.root
	root.linked = true
	if label == "" {
		root.bare = true
	} else {
		e.serve(r, label)
	}
	switch {
	case parent == nil:
		if r.parent != nil {
			root.multiParent = true
		}
		root.servedDirect = true
	case r.parent == nil && !root.servedDirect:
		r.parent = parent
	case r.parent != parent:
		root.multiParent = true
	}
}

// followHandler resolves a handler expression to the router it serves:
// through locals that hold a call, wrapper calls (the first authentication-
// named one is returned as label), http.StripPrefix, and a call of a function
// of the scanned tree that returns a router it built.
func (e *goExec) followHandler(h span) (r *goRouter, label string) {
	a := h
	for depth := 0; depth < 6; depth++ {
		a = trimSpan(e.file.code, a)
		segs, ok := parseChain(e.file.code, a)
		if !ok {
			return nil, ""
		}
		if r := e.eval(a); r != nil {
			return r, label
		}
		last := segs[len(segs)-1]
		if !last.call {
			if len(segs) != 1 {
				return nil, ""
			}
			// A local assigned in a branch or a loop body links as opaque:
			// the wrapper on one assignment may not be the value served.
			v, held, _ := e.localAt(segs[0].name, a.start)
			if !held {
				return nil, ""
			}
			a = v
			continue
		}
		if r := e.returnedRouter(segs); r != nil {
			return r, label
		}
		inner := splitArgs(e.file.code, last.args.start, last.args.end)
		if len(inner) == 0 {
			return nil, ""
		}
		var names []string
		for _, sg := range segs {
			names = append(names, sg.name)
		}
		if n, _ := goMiddlewareClass(strings.Join(names, ".")); n {
			label = firstNonEmpty(label, compact(e.file.sans[a.start:a.end]))
		}
		a = inner[0]
		if last.name == "StripPrefix" && len(inner) == 2 {
			a = inner[1]
		}
	}
	return nil, ""
}

// builtUnder finds a router this function built inside a returned wrapper
// call, such as securityHeaders(mux), with the first authentication-named
// wrapper on the way.
func (e *goExec) builtUnder(s span) (r *goRouter, label string) {
	for depth := 0; depth < 4; depth++ {
		s = trimSpan(e.file.code, s)
		segs, ok := parseChain(e.file.code, s)
		if !ok || !segs[len(segs)-1].call {
			return nil, ""
		}
		last := segs[len(segs)-1]
		var names []string
		for _, sg := range segs {
			names = append(names, sg.name)
		}
		if n, _ := goMiddlewareClass(strings.Join(names, ".")); n {
			label = firstNonEmpty(label, compact(e.file.sans[s.start:s.end]))
		}
		for _, arg := range splitArgs(e.file.code, last.args.start, last.args.end) {
			if r := e.eval(arg); r != nil && e.created[r] {
				return r, label
			}
		}
		inner := splitArgs(e.file.code, last.args.start, last.args.end)
		if len(inner) == 0 {
			return nil, ""
		}
		s = inner[0]
	}
	return nil, ""
}

// returnedRouter runs the function a call chain ends in, `pkg.New().Handler()`
// or `srv.Handler()`, when it is a function of the scanned tree that returns a
// router it built, and returns that router.
//
// A method is found through its receiver (#1278 review): `pkg.New().Handler()`
// and `srv := pkg.New(); srv.Handler()` look up Handler on the type pkg.New
// returns, in pkg. A receiver that comes from a package outside the scanned
// tree links nothing: a library's Handler is not the application's. Only a
// receiver nox cannot trace (a field, a parameter) falls back to a function of
// that name that is unique in this package, else across the scanned tree.
func (e *goExec) returnedRouter(segs []seg) *goRouter {
	if e.depth >= 8 {
		return nil
	}
	name := segs[len(segs)-1].name
	if imp, ok := e.file.imports[segs[0].name]; ok && len(segs) > 1 {
		p := e.ix.pkgForImport(imp)
		if p == nil {
			return nil
		}
		if len(segs) == 3 && segs[1].call {
			return e.runReturning(p, p.method(resultType(p.funcs[segs[1].name]), name), true)
		}
		return e.runReturning(p, p.funcs[name], false)
	}
	if len(segs) == 1 {
		return e.runReturning(e.pkg, e.pkg.funcs[name], false)
	}
	// A method on a value: only the receiver's type names the method. A
	// receiver whose type is not known links nothing; the tree's only
	// function of that name is not a stand-in for it, since a library
	// value's Handler would credit the app's own router (#1278).
	p, typ, known := e.chainType(segs[:len(segs)-1])
	if !known || p == nil {
		return nil
	}
	return e.runReturning(p, p.method(typ, name), true)
}

// holdFirstResult records that name holds the first result of rhs when rhs
// is a call, for typing a method later called on it.
func (e *goExec) holdFirstResult(name string, rhs span, rebind bool) {
	delete(e.litVars, name)
	if _, isRouter := e.vars[name]; isRouter {
		return
	}
	segs, ok := parseChain(e.file.code, rhs)
	e.holdLocal(name, rhs, rhs.end, ok && segs[len(segs)-1].call, rebind)
}

// chainType is the package and type name of the value segs denote: a local
// holding a constructor call or a composite literal, a parameter, the
// receiver, a call to a function of this package, then any struct fields
// selected from it. known is false when a step cannot be typed; p is nil
// when the type is in a package nox did not scan.
func (e *goExec) chainType(segs []seg) (p *goPkg, typ string, known bool) {
	head := segs[0]
	switch {
	case head.call:
		fn := e.pkg.funcs[head.name]
		if fn == nil {
			return nil, "", false
		}
		p, typ, known = e.ix.resolveType(fn.file, e.pkg, firstResult(fn.results))
	default:
		p, typ, known = e.localType(head.name)
	}
	for _, sg := range segs[1:] {
		if !known || p == nil {
			return p, typ, known
		}
		if sg.call {
			return nil, "", false
		}
		f, text := p.fieldType(typ, sg.name)
		if f == nil {
			return nil, "", false
		}
		p, typ, known = e.ix.resolveType(f, p, text)
	}
	return p, typ, known
}

// localType types a name in the running function: a local from a
// constructor call or a composite literal, a parameter, or the receiver.
func (e *goExec) localType(name string) (p *goPkg, typ string, known bool) {
	if vs := e.handlerVars[name]; len(vs) > 0 {
		switch v := vs[len(vs)-1]; {
		case v.opaque:
			return nil, "", false
		case v.held:
			return e.receiverType(v.rhs)
		}
	}
	if t, held := e.litVars[name]; held {
		return e.ix.resolveType(e.file, e.pkg, t)
	}
	if _, isVar := e.vars[name]; isVar || e.fn == nil {
		return nil, "", false
	}
	if name == e.fn.recvName && e.fn.recv != "" {
		return e.pkg, e.fn.recv, true
	}
	for i, n := range e.fn.params {
		if n == name {
			return e.ix.resolveType(e.fn.file, e.pkg, e.fn.types[i])
		}
	}
	return nil, "", false
}

// resolveType reads a type as written in file f of package p: "*pkg.T"
// names an import, "T" a type of p. A builtin, func, map, slice or
// interface type is not known.
func (ix *goIndex) resolveType(f *goFile, p *goPkg, text string) (*goPkg, string, bool) {
	t := strings.TrimLeft(strings.TrimSpace(text), "*")
	if i := strings.IndexByte(t, '['); i > 0 {
		t = t[:i]
	}
	if t == "" || strings.ContainsAny(t, " ()[]{}") {
		return nil, "", false
	}
	if q, name, ok := strings.Cut(t, "."); ok {
		imp, isImport := f.imports[q]
		if !isImport || !isPlainIdent(name) {
			return nil, "", false
		}
		return ix.pkgForImport(imp), name, true
	}
	if !isPlainIdent(t) {
		return nil, "", false
	}
	return p, t, true
}

// fieldType finds field name of struct type typ in p, and the file that
// declares it; nil when p declares no such struct field.
func (p *goPkg) fieldType(typ, name string) (f *goFile, text string) {
	re := regexp.MustCompile(`(?m)^type\s+` + srcfile.Quote(typ) + `\s*(?:\[[^\]]*\])?\s*struct\s*\{`)
	for _, file := range p.files {
		loc := re.FindStringIndex(file.code)
		if loc == nil {
			continue
		}
		end := matchClose(file.code, loc[1]-1)
		if end < 0 {
			return nil, ""
		}
		for _, line := range strings.Split(file.code[loc[1]:end], "\n") {
			fs := strings.Fields(line)
			if len(fs) < 2 {
				continue
			}
			for _, n := range strings.Split(strings.Join(fs[:len(fs)-1], ""), ",") {
				if n == name {
					return file, fs[len(fs)-1]
				}
			}
		}
		return nil, ""
	}
	return nil, ""
}

// literalType is the type of a composite literal or new(T) assigned from
// rhs: "&pkg.T{...}", "T{...}" and "new(pkg.T)" give "pkg.T" and "T". The
// statement splitter ends rhs before the literal's braces, so they are
// looked for in the code after it.
func literalType(code string, rhs span) (string, bool) {
	text := strings.TrimSpace(code[rhs.start:rhs.end])
	if strings.HasPrefix(text, "new(") && strings.HasSuffix(text, ")") {
		return strings.TrimSpace(text[4 : len(text)-1]), true
	}
	t := strings.TrimPrefix(text, "&")
	if i := strings.IndexByte(t, '{'); i > 0 {
		t = strings.TrimSpace(t[:i])
	} else if rest := strings.TrimLeft(code[rhs.end:], " \t"); !strings.HasPrefix(rest, "{") {
		return "", false
	}
	for _, part := range strings.Split(t, ".") {
		if !isPlainIdent(part) {
			return "", false
		}
	}
	return t, strings.Count(t, ".") <= 1
}

// firstResult is the type text of a result list's first result.
func firstResult(results string) string {
	r := strings.TrimPrefix(strings.TrimSpace(results), "(")
	if i := strings.IndexAny(r, ",)"); i >= 0 {
		r = r[:i]
	}
	f := strings.Fields(r)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// receiverType traces a local that holds a constructor call, `pkg.New(...)`
// or `New(...)`, to the package and the type name the constructor returns.
// traced is false when the value is not such a call; p is nil when the
// constructor is in a package nox did not scan.
func (e *goExec) receiverType(rhs span) (p *goPkg, typ string, traced bool) {
	segs, ok := parseChain(e.file.code, trimSpan(e.file.code, rhs))
	if !ok || !segs[len(segs)-1].call {
		return nil, "", false
	}
	switch {
	case len(segs) == 2:
		imp, isImport := e.file.imports[segs[0].name]
		if !isImport {
			return nil, "", false
		}
		p = e.ix.pkgForImport(imp)
		if p == nil {
			return nil, "", true
		}
	case len(segs) == 1:
		p = e.pkg
	default:
		return nil, "", false
	}
	ctor := p.funcs[segs[len(segs)-1].name]
	if ctor == nil {
		return nil, "", false
	}
	return p, resultType(ctor), true
}

// method finds the method name of type typ in p; any type when typ is "", if
// only one has it.
func (p *goPkg) method(typ, name string) *goFunc {
	var found *goFunc
	for _, fn := range p.all {
		if fn.name != name || fn.recv == "" || (typ != "" && fn.recv != typ) {
			continue
		}
		if found != nil {
			return nil
		}
		found = fn
	}
	return found
}

// resultType is the name of the type a function returns first, when it is a
// type of its own package: "*Server" and "(*Server, error)" give "Server".
func resultType(fn *goFunc) string {
	if fn == nil {
		return ""
	}
	r := strings.TrimPrefix(fn.results, "(")
	if i := strings.IndexAny(r, ",)"); i >= 0 {
		r = r[:i]
	}
	f := strings.Fields(r)
	if len(f) == 0 {
		return ""
	}
	t := typeName(f[len(f)-1])
	if strings.Contains(t, ".") {
		return ""
	}
	return t
}

// typeName strips a receiver or result down to its type name: "s *Server",
// "*Server[T]" and "Server" give "Server".
func typeName(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	t := strings.TrimLeft(f[len(f)-1], "*")
	if i := strings.IndexByte(t, '['); i >= 0 {
		t = t[:i]
	}
	return t
}

// runReturning runs fn and returns the router it returns when fn built it.
// exact: fn was found by its receiver's type, so another function of the
// same name does not make it ambiguous.
func (e *goExec) runReturning(p *goPkg, fn *goFunc, exact bool) *goRouter {
	if fn == nil || (fn.ambiguous && !exact) {
		return nil
	}
	r := e.ix.runFunc(p, fn, nil, e.opaque, e.depth+1, nil, nil, nil)
	if r == nil || !r.root.escaped {
		return nil
	}
	return r
}
