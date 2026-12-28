package authz

import (
	"regexp"
	"slices"
	"strings"
)

// Routes registered through a function of the project, and handlers that are served without
// a router (#1255).
//
//	func (t *table) add(method, path string, h http.HandlerFunc) {
//		t.mux.HandleFunc(method+" "+path, h)
//	}
//	routes.add("POST", "/v1/freeze", freeze)
//
// Such a function is run once more for each call, with the texts the call hands to it. The
// route stands at the call. A registration whose path stays unknown is listed as unread, so
// that the model doesn't pass over it.

// goSite is the call that a function is run for.
type goSite struct {
	caller *goExec
	args   []span
	start  int // where the arguments begin
	line   int
}

// goPlace is a line of a file.
type goPlace struct {
	file string
	line int
}

// goServed is a value with a ServeHTTP of its own that the program serves.
type goServed struct {
	typ, authn string
	place      goPlace
	loopback   bool
	body       goBodyRef
}

var goRegisters = regexp.MustCompile(`\.\s*(?:Handle|HandleFunc|Handler|HandlerFunc|Method|MethodFunc|Methods|Add|Any|Match|Mount|Route|Group|Path|PathPrefix|(?i:get|post|put|delete|patch|head|options|trace|connect))\s*\(`)

var goCallee = regexp.MustCompile(`([A-Za-z_]\w*)\s*\(`)

// maxText is how long a path may get: path = path + path doubles it.
const maxText = 1024

// maxForwards is how many calls are followed in one scan, those of a long function for as
// many as it has pieces, and how many routes they may give.
const maxForwards = 50_000

const piece = 512

// goSeen is a route that a call has registered.
type goSeen struct {
	rt          *goRouter
	method, rel string
	place       goPlace
}

// findForwarders marks the functions of a package that may register a route under a text
// they are handed: at a router, or by way of another such function.
func (p *goPkg) findForwarders() {
	calledIn := map[string][]*goFunc{}
	var todo []*goFunc
	for _, fn := range p.all {
		if !slices.ContainsFunc(fn.types, isGoString) {
			continue
		}
		body := fn.file.code[fn.body.start:fn.body.end]
		for _, m := range goCallee.FindAllStringSubmatch(body, -1) {
			if in := calledIn[m[1]]; len(in) == 0 || in[len(in)-1] != fn {
				calledIn[m[1]] = append(in, fn)
			}
		}
		if goRegisters.MatchString(body) {
			fn.takesPath = true
			todo = append(todo, fn)
		}
	}
	for ; len(todo) > 0; todo = todo[1:] {
		for _, fn := range calledIn[todo[0].name] {
			if !fn.takesPath {
				fn.takesPath = true
				todo = append(todo, fn)
			}
		}
		delete(calledIn, todo[0].name) // each name once
	}
}

func isGoString(t string) bool { return strings.TrimSpace(t) == "string" }

// forward runs the function that c calls with the texts it is handed.
func (e *goExec) forward(c stmtCall) {
	fn, p := e.ix.resolve(e.pkg, e.file, c.callee)
	byName := false // some method of that name, whatever it is called on
	if parts := strings.Split(c.callee, "."); len(parts) > 1 && e.file.imports[parts[0]] == "" {
		var segs []seg
		for _, name := range parts[:len(parts)-1] {
			segs = append(segs, seg{name: name})
		}
		if q, typ, known := e.chainType(segs); known && q != nil {
			fn, p = q.method(typ, parts[len(parts)-1]), q
		} else {
			byName = true
		}
	}
	if fn == nil || fn == e.fn || e.depth >= 8 || !fn.takesPath || fn.builder {
		return
	}
	site, texts := e.handing(fn, c.args, c.start)
	if site == nil { // too many of them
		e.ix.unreadAt = append(e.ix.unreadAt, e.place(lineAt(e.file.lineStarts, c.start)))
		return
	}
	if byName && !hasPath(texts) { // c.Get("user")
		return
	}
	x := newGoExec(e.ix, p, fn, e.argRouters(fn, c.args), e.opaque, e.depth+1, e.useAtCall(c.start))
	x.site, x.texts = site, texts
	x.region(fn.body.start, fn.body.end)
	x.finish()
}

// hasPath reports whether one of the texts holds a path.
func hasPath(texts map[string]string) bool {
	for _, text := range texts {
		if strings.Contains(text, "/") {
			return true
		}
	}
	return false
}

// run runs a function that builds or gets routers, with the texts it is handed if it may
// register a route under one.
func (e *goExec) run(p *goPkg, fn *goFunc, args span, start int) *goRouter {
	var site *goSite
	var texts map[string]string
	if fn.takesPath {
		site, texts = e.handing(fn, args, start)
	}
	return e.ix.runFunc(p, fn, e.argRouters(fn, args), e.opaque, e.depth+1, e.useAtCall(start), site, texts)
}

// handing is a call of fn, with the texts it hands over. It is nil after too many of them.
func (e *goExec) handing(fn *goFunc, list span, start int) (site *goSite, texts map[string]string) {
	if e.ix.forwards >= maxForwards {
		return nil, nil
	}
	e.ix.forwards += 1 + (fn.body.end-fn.body.start)/piece
	args := splitArgs(e.file.code, list.start, list.end)
	texts = map[string]string{}
	for i, name := range fn.params {
		if i >= len(args) || !isGoString(fn.types[i]) {
			continue
		}
		if text, ok := e.literal(args[i]); ok {
			texts[name] = text
		}
	}
	return &goSite{caller: e, args: args, start: list.start, line: lineAt(e.file.lineStarts, start)}, texts
}

// place is where a registration that depends on the call is written: the call.
func (e *goExec) place(line int) goPlace {
	if e.site == nil {
		return goPlace{e.file.path, line}
	}
	return e.site.caller.place(e.site.line)
}

// namesIt reports whether an expression has the name for itself: h, but not s.h.
func namesIt(code, name string) bool {
	for from := 0; name != ""; {
		i := strings.Index(code[from:], name)
		if i < 0 {
			break
		}
		at, end := from+i, from+i+len(name)
		if (at == 0 || !isIdentByte(code[at-1]) && code[at-1] != '.') && (end == len(code) || !isIdentByte(code[end])) {
			return true
		}
		from = end
	}
	return false
}

// handed reports whether an expression names a parameter of the function.
func (e *goExec) handed(s span) bool {
	return e.fn != nil && slices.ContainsFunc(e.fn.params, func(name string) bool {
		return namesIt(e.file.code[s.start:s.end], name)
	})
}

// unread notes a registration whose path is not known here. If it is handed in, the calls
// may tell, and if a call hands on what it was handed itself, the calls of that function.
func (e *goExec) unread(path span, line int) {
	at := goPlace{e.file.path, line}
	switch handed := e.handed(path); {
	case e.site == nil && handed:
		if _, told := e.ix.waiting[at]; !told {
			e.ix.waiting[at] = true
		}
	case e.site == nil:
		e.ix.unreadAt = append(e.ix.unreadAt, at)
	case handed:
		e.ix.waiting[at] = false
		for i, name := range e.fn.params {
			if i < len(e.site.args) && isGoString(e.fn.types[i]) && namesIt(e.file.code[path.start:path.end], name) && e.texts[name] == "" {
				e.site.caller.unread(e.site.args[i], e.site.line)
				return
			}
		}
		e.site.caller.unread(span{}, e.site.line) // changed on the way
	case e.fn != nil && e.fn.builder: // only run for its calls
		e.ix.unreadAt = append(e.ix.unreadAt, at)
	}
	// Else it is noted when the function is run on its own.
}

// followed notes that the calls have told what the registration on a line gets.
func (e *goExec) followed(line int) {
	for x := e; ; line, x = x.site.line, x.site.caller {
		e.ix.waiting[goPlace{x.file.path, line}] = false
		if x.site == nil {
			return
		}
	}
}

// unreadPlaces are the registrations that no route stands for.
func (ix *goIndex) unreadPlaces() []goPlace {
	out := slices.Clone(ix.unreadAt)
	for at, open := range ix.waiting {
		if open {
			out = append(out, at)
		}
	}
	slices.SortFunc(out, func(a, b goPlace) int {
		if a.file != b.file {
			return strings.Compare(a.file, b.file)
		}
		return a.line - b.line
	})
	return slices.Compact(out)
}

// text evaluates an expression of literals and of the texts the function was handed.
func (e *goExec) text(s span) (string, bool) {
	s = trimSpan(e.file.code, s)
	if text, ok := strictLiteral(e.file.raw, e.file.code, s); ok {
		return text, true
	}
	if len(e.texts) == 0 || s.end <= s.start {
		return "", false
	}
	code := e.file.code[s.start:s.end]
	if text, ok := e.texts[code]; ok {
		return text, true
	}
	if inner, ok := strings.CutPrefix(code, "strings.ToUpper("); ok && matchClose(code, len(code)-len(inner)-1) == len(code)-1 {
		text, ok := e.text(span{s.start + len("strings.ToUpper("), s.end - 1})
		return strings.ToUpper(text), ok
	}
	depth, from, out, parts := 0, s.start, "", 0
	for i := s.start; i <= s.end; i++ {
		if i < s.end {
			switch e.file.code[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
			if depth > 0 || e.file.code[i] != '+' {
				continue
			}
		}
		if i == s.end && parts == 0 {
			return "", false // nothing is joined
		}
		text, ok := e.text(span{from, i})
		if !ok || len(out)+len(text) > maxText {
			return "", false
		}
		out, from, parts = out+text, i+1, parts+1
	}
	return out, true
}

// setText keeps what a handed text is after an assignment.
func (e *goExec) setText(name string, rhs span) {
	if _, ok := e.texts[name]; !ok {
		return
	}
	text, ok := e.text(rhs)
	if !ok || e.nested {
		delete(e.texts, name)
		return
	}
	e.texts[name] = text
}

// goCompoundRe is path += "/x".
var goCompoundRe = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?:[-+*/%&|^]|<<|>>|&\^)=`)

// setNames are the names that a piece of code sets, in every place of a, b = c. A word of
// the statement around them (if, var) is among them.
func setNames(code string) []string {
	var out []string
	for i := 0; i < len(code); i++ {
		if code[i] != '=' {
			continue
		}
		if i+1 < len(code) && code[i+1] == '=' || i > 0 && strings.IndexByte("!=", code[i-1]) >= 0 ||
			i > 1 && (code[i-1] == '<' || code[i-1] == '>') && code[i-2] != code[i-1] {
			continue // a comparison
		}
		from := strings.LastIndexAny(code[max(0, i-200):i], ";{}\n") + 1 + max(0, i-200)
		for _, target := range strings.Split(strings.TrimRight(code[from:i], ":+-*/%&|^<> \t"), ",") {
			for _, word := range strings.Fields(target) {
				if identOnly.MatchString(word) {
					out = append(out, word)
				}
			}
		}
	}
	return out
}

// setsParam reports whether the function sets one of its parameters anew.
func (e *goExec) setsParam(name string) bool {
	if e.fn.sets == nil {
		e.fn.sets = map[string]bool{}
		for _, set := range setNames(e.fn.file.code[e.fn.body.start:e.fn.body.end]) {
			e.fn.sets[set] = true
		}
	}
	return e.fn.sets[name]
}

// goEvidence is what evidenceOf returns.
type goEvidence struct {
	authn, authz string
	ref          goBodyRef
}

// toldOf is evidenceOf for an argument of the call that is being followed. Each one is read
// once, and counts as a call that is followed.
func (e *goExec) toldOf(arg span) goEvidence {
	out, seen := e.told[arg]
	if seen || e.ix.forwards >= maxForwards {
		return out
	}
	e.ix.forwards += 1 + (arg.end-arg.start)/piece
	out.authn, out.authz, out.ref = e.evidenceOf(arg)
	if e.told == nil {
		e.told = map[span]goEvidence{}
	}
	e.told[arg] = out
	return out
}

// evidenceOf is handlerEvidence, which also looks at what the call hands over as the handler.
func (e *goExec) evidenceOf(h span) (authn, authz string, ref goBodyRef) {
	authn, authz, _, ref = e.handlerEvidence(h)
	if e.site == nil || e.fn == nil {
		return authn, authz, ref
	}
	for i, name := range e.fn.params {
		if i >= len(e.site.args) || name == "" || isGoString(e.fn.types[i]) || e.setsParam(name) || !namesIt(e.file.code[h.start:h.end], name) {
			continue
		}
		told := e.site.caller.toldOf(e.site.args[i])
		authn, authz = firstNonEmpty(authn, told.authn), firstNonEmpty(authz, told.authz)
		if ref.file == nil {
			ref = told.ref
		}
	}
	return authn, authz, ref
}

var (
	goServeRe   = regexp.MustCompile(`\bhttp\s*\.\s*Serve(?:TLS)?\s*\(`)
	goServesOn  = regexp.MustCompile(`(\w*)\s*\.\s*Serve(?:TLS)?\s*\(([^(),]*)`)
	goAddrSet   = regexp.MustCompile(`(\w*)\s*\.\s*Addr\s*=[^=]`)
	goServerRe  = regexp.MustCompile(`\bhttp\s*\.\s*Server\s*\{`)
	goServerVar = regexp.MustCompile(`([A-Za-z_]\w*)\s*:=\s*&?\s*http\s*\.\s*Server\s*$`)
	goAddressOf = regexp.MustCompile(`(?:^|[^&])&\s*([A-Za-z_]\w*)`)
	goListens   = regexp.MustCompile(`([A-Za-z_]\w*)\s*(?:,\s*\w+\s*)?:?=\s*net\s*\.\s*Listen\s*\(`)
)

// goHandsOn is a ServeHTTP that does nothing but call that of a field.
var goHandsOn = regexp.MustCompile(`^\{?\s*\w+\.(\w+)\.ServeHTTP\(\s*\w+\s*,\s*\w+\s*\)\s*\}?$`)

// handsOnToRouter reports a ServeHTTP that only calls the one of a field, if every field of
// that name in the package is a router.
func (p *goPkg) handsOnToRouter(body string) bool {
	m := goHandsOn.FindStringSubmatch(body)
	if m == nil {
		return false
	}
	if p.routers == nil {
		p.routers = map[string]bool{}
		for _, f := range p.files {
			for _, d := range goFields.FindAllStringSubmatch(f.code, -1) {
				for _, name := range strings.Split(d[1], ",") {
					name = strings.TrimSpace(name)
					before, known := p.routers[name]
					p.routers[name] = goRouterType.MatchString(d[2]) && (before || !known)
				}
			}
		}
	}
	return p.routers[m[1]]
}

// goFields are names with their type at the start of a line, as in a struct.
var goFields = regexp.MustCompile(`(?m)^[ \t]*(?:type\s+\w+\s+struct\s*\{[ \t]*)?(\w+(?:[ \t]*,[ \t]*\w+)*)[ \t]+([*\w.]+)`)

// goRouterType is a type whose routes are read.
var goRouterType = regexp.MustCompile(`^(?:\*http\.ServeMux|chi\.Router|\*chi\.Mux|\*mux\.Router|\*gin\.Engine|\*echo\.Echo)$`)

// maxServers is how many servers written out in one function are looked at.
const maxServers = 64

// bindHandler records a value with its own ServeHTTP that is served, locally or not. A
// server that is written out counts as one that runs.
func (e *goExec) bindHandler(local bool, handler span) {
	a, authn := trimSpan(e.file.code, handler), ""
	for range 4 {
		p, typ := e.valueType(a)
		if p != nil && typ != "" {
			if serve := p.method(typ, "ServeHTTP"); serve != nil {
				ref := goBodyRef{serve.file, serve.body.start, serve.body.end}
				kind, known := e.ix.serveds[ref]
				if !known {
					body := serve.file.sans[ref.from:ref.to]
					kind = goServeKind{p.handsOnToRouter(body), goInlineAuthRe.MatchString(body)}
					if e.ix.serveds == nil {
						e.ix.serveds = map[goBodyRef]goServeKind{}
					}
					e.ix.serveds[ref] = kind
				}
				if kind.handsOn {
					return // it only has a router, whose routes are listed
				}
				if kind.checks {
					authn = firstNonEmpty(authn, inlineAuthLabel)
				}
				line := lineAt(e.file.lineStarts, handler.start)
				e.ix.served = append(e.ix.served, goServed{typ: typ, authn: authn, place: e.place(line),
					loopback: local, body: ref})
				return
			}
		}
		// logged(auth(x)): the value is inside.
		segs, ok := parseChain(e.file.code, a)
		if !ok || !segs[len(segs)-1].call {
			return
		}
		args := splitArgs(e.file.code, segs[len(segs)-1].args.start, segs[len(segs)-1].args.end)
		if len(args) == 0 {
			return
		}
		n, _ := e.mwEvidence(a)
		authn, a = firstNonEmpty(authn, n), trimSpan(e.file.code, args[0])
	}
}

// valueType is the package and type of a value of the scanned tree.
func (e *goExec) valueType(a span) (in *goPkg, name string) {
	if t, ok := literalType(e.file.code, a); ok {
		p, typ, _ := e.ix.resolveType(e.file, e.pkg, t)
		return p, typ
	}
	for a.end > a.start && e.file.code[a.start] == '&' {
		a.start++
	}
	segs, ok := parseChain(e.file.code, a)
	if !ok {
		return nil, ""
	}
	if segs[len(segs)-1].call {
		p, typ, _ := e.receiverType(a)
		return p, typ
	}
	p, typ, _ := e.chainType(segs)
	return p, typ
}

// localAddr reports a literal address of this machine.
func (e *goExec) localAddr(addr span) bool {
	if addr.end <= addr.start {
		return false
	}
	text, ok := e.literal(addr)
	return ok && isLoopbackAddr(text)
}

// serverLocal reports whether the server written out at open can only listen on this
// machine: by its address, if the function serves no other listener than such; without one
// if it stays in a variable that does nothing but serve listeners of this machine.
func (e *goExec) serverLocal(addr span, open int) bool {
	if e.fn == nil {
		return e.localAddr(addr)
	}
	e.serves().servers++
	if e.serving.servers > maxServers {
		return false // each one reads the whole function
	}
	code := e.file.code[e.fn.body.start:e.fn.body.end]
	name, serves, alone, others := "", false, 0, false
	if m := goServerVar.FindStringSubmatch(e.file.code[e.fn.body.start:max(open, e.fn.body.start)]); len(m) > 1 {
		name = m[1]
		for _, use := range regexp.MustCompile(`(?:^|[^\w.])`+name+`\b\s*(?:\.\s*(\w+)(?:[ \t]*(\())?|([!=]=))?`).FindAllStringSubmatch(code, -1) {
			switch use[1] {
			case "Serve", "ServeTLS":
				if use[2] == "" {
					return false // the method, under another name
				}
				serves = true
			case "Shutdown", "Close":
			case "":
				if use[3] == "" { // not `srv != nil`
					alone++ // where it is made, or handed on
				}
			default:
				others = true
			}
		}
	}
	// What is done to another one is done to this one, if it can go by another name.
	own := func(of string) bool { return alone != 1 || of == name }
	for _, on := range goServesOn.FindAllStringSubmatchIndex(code, -1) {
		if own(code[on[2]:on[3]]) && !e.listensHere(strings.TrimSpace(code[on[4]:on[5]]), e.fn.body.start+on[0]) {
			return false
		}
	}
	for _, set := range goAddrSet.FindAllStringSubmatch(code, -1) {
		if own(set[1]) {
			return false // it may be public
		}
	}
	if addr.end > addr.start {
		return e.localAddr(addr)
	}
	return serves && alone == 1 && !others
}

// listensHere reports a listener that the function has opened at a loopback address before
// at, and sets nowhere else.
func (e *goExec) listensHere(name string, at int) bool {
	if !identOnly.MatchString(name) || slices.Contains(e.fn.params, name) {
		return false
	}
	if e.serves().listeners == nil {
		e.serving.listeners = e.localListeners()
	}
	opened, ok := e.serving.listeners[name]
	return ok && opened < at
}

// localListeners are the listeners that the function opens at a loopback address in no
// block of its own, and sets nowhere else, with the place of the first one.
func (e *goExec) localListeners() map[string]int {
	code, from := e.file.code, e.fn.body.start
	body := code[from:e.fn.body.end]
	left, out := map[string]int{}, map[string]int{}
	for _, set := range setNames(body) {
		left[set]++
	}
	depth, seen := 0, 0
	for _, l := range goListens.FindAllStringSubmatchIndex(body, -1) {
		depth += strings.Count(body[seen:l[2]], "{") - strings.Count(body[seen:l[2]], "}")
		seen = l[2]
		open := from + l[1] - 1
		end := matchClose(code, open)
		// if ln, err := net.Listen(…); err == nil { ends with its block.
		first := strings.TrimSpace(body[strings.LastIndexAny(body[:l[2]], "\n;{}")+1 : l[2]])
		if end < 0 || depth != 0 || first != "" && first != "var" {
			continue
		}
		if args := splitArgs(code, open+1, end); len(args) == 2 && e.localAddr(args[1]) {
			name := body[l[2]:l[3]]
			left[name]--
			if _, seen := out[name]; !seen {
				out[name] = open
			}
		}
	}
	for _, m := range goAddressOf.FindAllStringSubmatch(body, -1) {
		delete(out, m[1]) // replace(&ln)
	}
	for name := range out {
		if left[name] != 0 {
			delete(out, name)
		}
	}
	return out
}

var goName = regexp.MustCompile(`[A-Za-z_]\w*`)

var identOnly = regexp.MustCompile(`^[A-Za-z_]\w*$`)
