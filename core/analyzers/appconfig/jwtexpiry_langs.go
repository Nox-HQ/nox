package appconfig

import (
	"bytes"
	"regexp"
	"sort"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/srcfile"
)

// ---------------------------------------------------------------------------
// JavaScript / TypeScript

var (
	// A sign call, by the receiver that decides where its default expiry
	// comes from. Group 1 starts at the receiver.
	jsLibSignRe     = regexp.MustCompile(`(?:^|[^.\w$])(jwt|jsonwebtoken)\s*\.\s*sign\s*\(`)
	jsFastifySignRe = regexp.MustCompile(`(?:^|[^\w$])((?:app|fastify|server|instance|[A-Za-z]*Fastify)\s*\.\s*jwt\s*\.\s*sign|reply\s*\.\s*jwtSign)\s*\(`)
	jsNestSignRe    = regexp.MustCompile(`(?:^|[^\w$])(this\s*\.\s*(?:jwtService|jwt|jwtSvc)\s*\.\s*sign(?:Async)?)\s*\(`)

	// jsExpRe is an expiry in an argument list or an object: expiresIn, maxAge,
	// an exp key (also as a shorthand property).
	jsExpRe = regexp.MustCompile(`\bexpiresIn\b|\bmaxAge\b|(?:^|[{,\s])exp\s*[:,}]|["']exp["']`)

	// jsFuncRe is a line that opens a function.
	jsFuncRe = regexp.MustCompile(`(?m)^\s*(?:export\s+)?(?:async\s+)?function\b|=>\s*\{\s*$|^\s*(?:public\s+|private\s+|protected\s+|static\s+)*async\s+\w+\s*\(|^\s*(?:public|private|protected)\s+(?:static\s+)?\w+\s*\(`)

	// jsJWTBindingRe is what the name jwt is bound to; group 1 or 2 is the module.
	jsJWTBindingRe = regexp.MustCompile(`import\s+(?:\*\s+as\s+)?jwt\s+from\s+['"]([^'"]+)['"]|\b(?:const|let|var)\s+jwt\s*=\s*(?:await\s+)?require\(\s*['"]([^'"]+)['"]\s*\)`)

	jsRegisterRe  = regexp.MustCompile(`\.\s*register\s*\(`)
	jsNestRegRe   = regexp.MustCompile(`\bJwtModule\s*\.\s*(register|registerAsync)\s*\(`)
	jsFastifyImpt = regexp.MustCompile(`import\s+(\w+)\s*(?:,\s*\{[^}]*\})?\s+from\s+['"](?:@fastify/jwt|fastify-jwt)['"]|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?require\(\s*['"](?:@fastify/jwt|fastify-jwt)['"]\s*\)`)
	jsFastifyName = regexp.MustCompile(`^(?:fastifyJwt|fastifyJWT|fastify_jwt|jwt|jwtPlugin)$`)
	jsFastifyMod  = regexp.MustCompile(`@fastify/jwt|fastify-jwt`)
	jsSignKeyRe   = regexp.MustCompile(`["']?\bsign["']?\s*:\s*(\{)?`)
	jsSecretKeyRe = regexp.MustCompile(`["']?\b(?:secret|privateKey)["']?\s*[:,}]`)
	jsSignOptsRe  = regexp.MustCompile(`\bsignOptions\s*:\s*(\{)?`)
)

// jwtBoundElsewhere reports that the file binds the name jwt to a module that
// is not jsonwebtoken (a project's own wrapper), whose sign may set its own
// expiry.
func (t *jwtText) jwtBoundElsewhere() bool {
	for _, m := range t.inCode(jsJWTBindingRe) {
		mod := ""
		if m[2] >= 0 {
			mod = string(t.code[m[2]:m[3]])
		} else if m[4] >= 0 {
			mod = string(t.code[m[4]:m[5]])
		}
		if !bytes.Contains([]byte(mod), []byte("jsonwebtoken")) {
			return true
		}
	}
	return false
}

type jsSignCall struct {
	start, open int
	kind        jwtKind
	opt         int // index of the options argument
}

// scanJSIssue appends the issued-no-exp findings of a JS/TS file to out; a
// plugin call's finding waits for the project's registrations.
func (t *jwtText) scanJSIssue(out []findings.Finding) ([]findings.Finding, []pendingJWT) {
	var calls []jsSignCall
	other := t.jwtBoundElsewhere()
	for _, m := range t.onMasked(jsLibSignRe) {
		if string(t.masked[m[2]:m[3]]) == "jwt" && other {
			continue
		}
		calls = append(calls, jsSignCall{m[2], m[1] - 1, kindLibrary, 2})
	}
	for _, m := range t.onMasked(jsFastifySignRe) {
		calls = append(calls, jsSignCall{m[2], m[1] - 1, kindFastify, 1})
	}
	for _, m := range t.onMasked(jsNestSignRe) {
		calls = append(calls, jsSignCall{m[2], m[1] - 1, kindNest, 1})
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].start < calls[j].start })
	var pend []pendingJWT
	for _, c := range calls {
		if !t.jsMissingExpiry(c) {
			continue
		}
		f := t.finding(c.start, shapeIssuedNoExp)
		if c.kind == kindLibrary {
			out = append(out, f)
		} else {
			pend = append(pend, pendingJWT{kind: c.kind, finding: f})
		}
	}
	return out, pend
}

// jsMissingExpiry reports a sign call whose arguments carry no expiry and
// whose payload and options, where visible, carry none either.
func (t *jwtText) jsMissingExpiry(c jsSignCall) bool {
	args, end := t.args(c.open)
	if end < 0 || len(args) == 0 {
		return false
	}
	all := t.code[args[0].start:args[len(args)-1].end]
	if bytes.Contains(all, []byte("...")) || jsExpRe.Match(all) {
		return false
	}
	fn := t.funcStart(c.open, jsFuncRe)
	pay := t.text(args[0])
	switch {
	case pay[0] == '{':
	case bareIdentRe.Match(pay):
		name := string(pay)
		d := t.lastDecl(fn, c.open, name, "{")
		if d.found && !d.literal {
			return false // built by a call: not seen
		}
		if d.literal && (bytes.Contains(t.code[d.body.start:d.body.end], []byte("...")) || jsExpRe.Match(t.code[d.body.start:d.body.end])) {
			return false
		}
		if t.assignsKey(fn, c.open, name, `exp|expiresIn`) ||
			regexp.MustCompile(`Object\s*\.\s*assign\s*\(\s*`+srcfile.Quote(name)+`\b[^;]{0,200}\bexp`).Match(t.code[fn:c.open]) {
			return false
		}
	default:
		return false
	}
	if len(args) > c.opt {
		opt := t.text(args[c.opt])
		switch {
		case opt[0] == '{', bytes.Contains(opt, []byte("=>")), bytes.HasPrefix(opt, []byte("function")), bytes.HasPrefix(opt, []byte("async")):
		case bareIdentRe.Match(opt):
			d := t.lastDecl(fn, c.open, string(opt), "{")
			if !d.literal || jsExpRe.Match(t.code[d.body.start:d.body.end]) || bytes.Contains(t.code[d.body.start:d.body.end], []byte("...")) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// jsRegistry reads what a file registers: the sign expiry default of the
// Fastify and NestJS JWT plugins.
func (t *jwtText) jsRegistry() jwtRegistry {
	var r jwtRegistry
	if !bytes.Contains(t.content, []byte("register")) && !bytes.Contains(t.content, []byte("Register")) {
		return r
	}
	names := map[string]bool{}
	for _, m := range t.inCode(jsFastifyImpt) {
		for _, g := range []int{2, 4} {
			if m[g] >= 0 {
				names[string(t.code[m[g]:m[g+1]])] = true
			}
		}
	}
	for _, m := range t.onMasked(jsRegisterRe) {
		args, end := t.args(m[1] - 1)
		if end < 0 || len(args) < 2 {
			continue
		}
		first := t.text(args[0])
		if !names[string(first)] && !jsFastifyName.Match(first) && !jsFastifyMod.Match(first) {
			continue
		}
		switch t.fastifyOptions(args[1]) {
		case regSetsExpiry:
			r.fastifyExp = true
		case regNoExpiry:
			r.fastifyNoExp = true
		}
	}
	for _, m := range t.onMasked(jsNestRegRe) {
		args, end := t.args(m[1] - 1)
		if end < 0 || len(args) == 0 {
			continue
		}
		switch t.nestOptions(args[0], string(t.masked[m[2]:m[3]]) == "registerAsync") {
		case regSetsExpiry:
			r.nestExp = true
		case regNoExpiry:
			r.nestNoExp = true
		}
	}
	return r
}

type regVerdict int

const (
	regUnknown regVerdict = iota
	regSetsExpiry
	regNoExpiry
)

// literalAfter returns the code of the object literal whose "{" ends match m of re
// within sp (group 1), or false when the value is not an object literal.
func (t *jwtText) literalAfter(sp span, re *regexp.Regexp) (body []byte, keyFound, literal bool) {
	loc := re.FindSubmatchIndex(t.code[sp.start:sp.end])
	if len(loc) < 4 || t.masked[sp.start+loc[0]] != t.code[sp.start+loc[0]] {
		return nil, false, false
	}
	if loc[2] < 0 {
		return nil, true, false
	}
	open := sp.start + loc[3] - 1
	end := t.closeOf(open)
	if end < 0 {
		return nil, true, false
	}
	return t.code[open : end+1], true, true
}

func (t *jwtText) fastifyOptions(sp span) regVerdict {
	txt := t.text(sp)
	if txt[0] != '{' || bytes.Contains(txt, []byte("...")) {
		return regUnknown
	}
	body, found, literal := t.literalAfter(sp, jsSignKeyRe)
	switch {
	case found && !literal:
		return regUnknown // sign: someOptions
	case literal && jsExpRe.Match(body):
		return regSetsExpiry
	case literal:
		return regNoExpiry
	}
	if jsSecretKeyRe.Match(txt) {
		return regNoExpiry // registered with a key and no sign defaults
	}
	return regUnknown
}

func (t *jwtText) nestOptions(sp span, async bool) regVerdict {
	txt := t.text(sp)
	body, found, literal := t.literalAfter(sp, jsSignOptsRe)
	switch {
	case found && !literal:
		return regUnknown
	case literal && jsExpRe.Match(body):
		return regSetsExpiry
	case literal:
		return regNoExpiry
	}
	if bytes.Contains(txt, []byte("...")) {
		return regUnknown
	}
	if async && !bytes.Contains(txt, []byte("useFactory")) {
		return regUnknown // useClass / useExisting: options live elsewhere
	}
	if !async && txt[0] != '{' {
		return regUnknown
	}
	return regNoExpiry
}

// ---------------------------------------------------------------------------
// Python

var (
	pyEncodeRe = regexp.MustCompile(`(?:^|[^.\w])(jwt)\s*\.\s*encode\s*\(`)
	pyImportRe = regexp.MustCompile(`(?m)^\s*(?:import\s+jwt\b|from\s+jose\s+import\b[^\n]*\bjwt\b|import\s+jose\b|from\s+jwt\s+import\b)`)
	pyDefRe    = regexp.MustCompile(`(?m)^\s*(?:async\s+)?def\s`)
	pyKwRe     = regexp.MustCompile(`^(\w+)\s*=[^=]`)
	pyExpKey   = regexp.MustCompile(`["']exp["']\s*:`)
)

func (t *jwtText) scanPythonIssue() []findings.Finding {
	if !pyImportRe.Match(t.masked) {
		return nil
	}
	var out []findings.Finding
	for _, m := range t.onMasked(pyEncodeRe) {
		args, end := t.args(m[1] - 1)
		if end < 0 || len(args) == 0 {
			continue
		}
		var pay *span
		for i := range args {
			if kw := pyKwRe.FindSubmatch(t.text(args[i])); kw != nil {
				if string(kw[1]) == "payload" {
					v := t.valueAfterEq(args[i])
					pay = &v
				}
				continue
			}
			if pay == nil && !bytes.HasPrefix(t.text(args[i]), []byte("**")) {
				pay = &args[i]
			}
		}
		if pay == nil || t.pyHasExpiry(*pay, m[1]-1) {
			continue
		}
		out = append(out, t.finding(m[2], shapeIssuedNoExp))
	}
	return out
}

func (t *jwtText) valueAfterEq(sp span) span {
	for i := sp.start; i < sp.end; i++ {
		if t.masked[i] == '=' {
			s := i + 1
			for s < sp.end && isSpaceByte(t.code[s]) {
				s++
			}
			return span{s, sp.end}
		}
	}
	return sp
}

// pyHasExpiry reports a payload that carries exp, or that cannot be read.
func (t *jwtText) pyHasExpiry(pay span, call int) bool {
	txt := t.text(pay)
	switch {
	case txt[0] == '{':
		return bytes.Contains(txt, []byte("**")) || pyExpKey.Match(txt)
	case bytes.HasPrefix(txt, []byte("dict(")):
		return regexp.MustCompile(`\bexp\s*=|\*\*`).Match(txt)
	case bareIdentRe.Match(txt):
		name := string(txt)
		fn := t.funcStart(call, pyDefRe)
		d := t.lastDecl(fn, call, name, "{", "dict(")
		if d.found && !d.literal {
			return true // built by a call (data.copy()): not seen
		}
		if d.literal {
			body := t.code[d.body.start:d.body.end]
			if bytes.Contains(body, []byte("**")) || pyExpKey.Match(body) || regexp.MustCompile(`\bexp\s*=`).Match(body) {
				return true
			}
		}
		if t.assignsKey(fn, call, name, `exp`) ||
			regexp.MustCompile(srcfile.Quote(name)+`\s*\.\s*update\s*\([^)]{0,300}\bexp\b`).Match(t.code[fn:call]) {
			return true
		}
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// Java / Kotlin

var (
	jjwtBuilderRe = regexp.MustCompile(`\bJwts\s*\.\s*builder\s*\(\s*\)`)
	auth0CreateRe = regexp.MustCompile(`\bJWT\s*\.\s*create\s*\(\s*\)`)
	jjwtDoneRe    = regexp.MustCompile(`\.\s*compact\s*\(`)
	auth0DoneRe   = regexp.MustCompile(`\.\s*sign\s*\(`)
	jjwtExpRe     = regexp.MustCompile(`\.\s*(?:setExpiration|expiration)\s*\(|["']exp["']|\bClaims\s*\.\s*EXPIRATION\b`)
	auth0ExpRe    = regexp.MustCompile(`\.\s*withExpiresAt(?:Instant)?\s*\(|\.\s*withPayload\s*\(|["']exp["']`)
	jjwtClaimsArg = regexp.MustCompile(`\.\s*(?:setClaims|claims|addClaims)\s*\(\s*([^)]*)`)
	claimsLiteral = regexp.MustCompile(`^(?:new\s|(?:Map|ImmutableMap|Collections)\s*\.|mapOf\b|hashMapOf\b|mutableMapOf\b)`)
	javaFuncRe    = regexp.MustCompile(`(?m)^\s*(?:(?:public|private|protected|static|final|override|suspend|open)\s+)+[^;=\n]*\(|^\s*fun\s`)
	jwtExpKeyRe   = regexp.MustCompile(`["']exp["']|\bClaims\s*\.\s*EXPIRATION\b|\.\s*setExpiration\s*\(`)
)

func (t *jwtText) scanJavaIssue() []findings.Finding {
	if t.storeEnforcesExpiry() {
		return nil
	}
	var out []findings.Finding
	chains := []struct {
		start, done, exp *regexp.Regexp
		claims           bool
	}{
		{jjwtBuilderRe, jjwtDoneRe, jjwtExpRe, true},
		{auth0CreateRe, auth0DoneRe, auth0ExpRe, false},
	}
	for _, c := range chains {
		for _, m := range t.onMasked(c.start) {
			end := t.stmtEnd(m[0])
			if !c.done.Match(t.masked[m[0]:end]) {
				continue // a builder finished elsewhere: not seen
			}
			chain := t.code[m[0]:end]
			if c.exp.Match(chain) || (c.claims && t.claimsCarryExpiry(m[0], end)) {
				continue
			}
			out = append(out, t.finding(m[0], shapeIssuedNoExp))
		}
	}
	return out
}

// claimsCarryExpiry reports a chain that takes its claims from a variable or a
// call whose expiry is set above, or that cannot be read.
func (t *jwtText) claimsCarryExpiry(from, end int) bool {
	for _, m := range jjwtClaimsArg.FindAllSubmatchIndex(t.code[from:end], -1) {
		arg := bytes.TrimSpace(t.code[from+m[2] : from+m[3]])
		if len(arg) == 0 || claimsLiteral.Match(arg) {
			continue
		}
		if !bareIdentRe.Match(arg) {
			return true // a call result: not seen
		}
		fn := t.funcStart(from, javaFuncRe)
		if jwtExpKeyRe.Match(t.code[fn:from]) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Go

var (
	goNewClaimsRe = regexp.MustCompile(`\bjwt\s*\.\s*NewWithClaims\s*\(`)
	goFuncRe      = regexp.MustCompile(`(?m)^func\b`)
	goLiteralRe   = regexp.MustCompile(`^&?\s*((?:\w+\s*\.\s*)?\w+)\s*\{`)
	goExpKey      = regexp.MustCompile(`["']exp["']\s*:`)
	goEmbedRe     = regexp.MustCompile(`\b(?:jwt\s*\.\s*)?(?:RegisteredClaims|StandardClaims)\b`)
)

func (t *jwtText) scanGoIssue() []findings.Finding {
	if !bytes.Contains(t.content, []byte("golang-jwt")) && !bytes.Contains(t.content, []byte("jwt-go")) {
		return nil
	}
	var out []findings.Finding
	for _, m := range t.onMasked(goNewClaimsRe) {
		args, end := t.args(m[1] - 1)
		if end < 0 || len(args) < 2 {
			continue
		}
		if t.goClaimsLackExpiry(args[1], m[0], end) {
			out = append(out, t.finding(m[0], shapeIssuedNoExp))
		}
	}
	return out
}

// goClaimsLackExpiry reports a claims argument whose literal is visible and
// sets no expiry.
func (t *jwtText) goClaimsLackExpiry(arg span, call, callEnd int) bool {
	txt := t.text(arg)
	if bareIdentRe.Match(txt) {
		name := string(txt)
		fn := t.funcStart(call, goFuncRe)
		d := t.lastDeclGo(fn, call, name)
		switch {
		case !d.found:
			return false
		case d.literal && !t.goLiteralLacksExpiry(d.typ, d.body):
			return false
		case !d.literal && !t.goReadableType(d.typ):
			return false
		}
		return !t.goAssignsExpiry(d.start, callEnd, name)
	}
	loc := goLiteralRe.FindSubmatchIndex(txt)
	if loc == nil {
		return false
	}
	typ := string(bytes.Join(bytes.Fields(txt[loc[2]:loc[3]]), nil))
	open := arg.start + loc[1] - 1
	endB := t.closeOf(open)
	return endB >= 0 && t.goLiteralLacksExpiry(typ, span{open, endB + 1})
}

type goDecl struct {
	found, literal bool
	typ            string
	body           span
	start          int
}

// lastDeclGo finds `name := T{...}`, `name := &T{...}` or `var name T`.
func (t *jwtText) lastDeclGo(from, to int, name string) goDecl {
	n := srcfile.Quote(name)
	lit := regexp.MustCompile(`(?:^|[^.\w])` + n + `\s*:?=\s*&?\s*((?:\w+\s*\.\s*)?\w+)\s*\{`)
	vr := regexp.MustCompile(`\bvar\s+` + n + `\s+\*?((?:\w+\s*\.\s*)?\w+)\s*(?:$|\n|=)`)
	var d goDecl
	for _, m := range lit.FindAllSubmatchIndex(t.masked[from:to], -1) {
		open := from + m[1] - 1
		endB := t.closeOf(open)
		if endB < 0 {
			continue
		}
		d = goDecl{found: true, literal: true, typ: string(bytes.Join(bytes.Fields(t.masked[from+m[2]:from+m[3]]), nil)), body: span{open, endB + 1}, start: from + m[0]}
	}
	if !d.found {
		for _, m := range vr.FindAllSubmatchIndex(t.masked[from:to], -1) {
			d = goDecl{found: true, typ: string(bytes.Join(bytes.Fields(t.masked[from+m[2]:from+m[3]]), nil)), start: from + m[0]}
		}
	}
	return d
}

func isGoMapClaims(typ string) bool {
	return typ == "jwt.MapClaims" || typ == "MapClaims"
}

func isGoRegistered(typ string) bool {
	switch typ {
	case "jwt.RegisteredClaims", "jwt.StandardClaims", "RegisteredClaims", "StandardClaims":
		return true
	}
	return false
}

// goReadableType reports a claims type whose expiry is a field or a key: a
// map, the registered claims, or a struct of this file embedding them.
func (t *jwtText) goReadableType(typ string) bool {
	if isGoMapClaims(typ) || isGoRegistered(typ) {
		return true
	}
	loc := regexp.MustCompile(`\btype\s+` + srcfile.Quote(typ) + `\s+struct\s*\{`).FindIndex(t.masked)
	if loc == nil {
		return false
	}
	end := t.closeOf(loc[1] - 1)
	return end >= 0 && goEmbedRe.Match(t.masked[loc[1]:end])
}

// goLiteralLacksExpiry reports a readable claims literal that sets no expiry.
func (t *jwtText) goLiteralLacksExpiry(typ string, body span) bool {
	b := t.code[body.start:body.end]
	if isGoMapClaims(typ) {
		return !goExpKey.Match(b)
	}
	return t.goReadableType(typ) && !bytes.Contains(b, []byte("ExpiresAt"))
}

// goAssignsExpiry reports an expiry assigned on the claims variable between
// its declaration and a little past the call.
func (t *jwtText) goAssignsExpiry(from, callEnd int, name string) bool {
	to := min(len(t.code), callEnd+1500)
	n := srcfile.Quote(name)
	return regexp.MustCompile(n + `\s*\[\s*"exp"\s*\]\s*=[^=]|\b` + n + `\s*\.\s*(?:\w+\s*\.\s*)?ExpiresAt\s*=[^=]`).Match(t.code[from:to])
}

// ---------------------------------------------------------------------------
// C#

var (
	csTokenRe   = regexp.MustCompile(`\bnew\s+JwtSecurityToken\s*\(`)
	csDescRe    = regexp.MustCompile(`\bnew\s+SecurityTokenDescriptor\b\s*(\(\s*\))?\s*(\{)?`)
	csNamedRe   = regexp.MustCompile(`^\w+\s*:[^:]`)
	csExpiresRe = regexp.MustCompile(`^expires\s*:`)
	csExpSetRe  = regexp.MustCompile(`\bExpires\s*=[^=]`)
)

func (t *jwtText) scanCSharpIssue() []findings.Finding {
	var out []findings.Finding
	for _, m := range t.onMasked(csTokenRe) {
		args, end := t.args(m[1] - 1)
		if end < 0 || len(args) < 3 {
			continue // the parse form: JwtSecurityToken(encodedToken)
		}
		named, expires := false, false
		for _, a := range args {
			if csNamedRe.Match(t.text(a)) {
				named = true
				expires = expires || csExpiresRe.Match(t.text(a))
			}
		}
		if expires || (!named && len(args) >= 5 && string(t.text(args[4])) != "null") {
			continue
		}
		out = append(out, t.finding(m[0], shapeIssuedNoExp))
	}
	for _, m := range t.onMasked(csDescRe) {
		if m[4] >= 0 { // an initializer
			open := m[5] - 1
			endB := t.closeOf(open)
			if endB < 0 || csExpSetRe.Match(t.code[open:endB]) {
				continue
			}
		} else if regexp.MustCompile(`\.\s*Expires\s*=[^=]`).Match(t.code) {
			continue
		}
		out = append(out, t.finding(m[0], shapeIssuedNoExp))
	}
	return out
}

// ---------------------------------------------------------------------------
// PHP

var (
	phpEncodeRe = regexp.MustCompile(`\bJWT\s*::\s*encode\s*\(`)
	phpFuncRe   = regexp.MustCompile(`(?m)\bfunction\b`)
	phpExpKey   = regexp.MustCompile(`["']exp["']\s*=>`)
	phpMergeRe  = regexp.MustCompile(`array_merge\s*\(\s*\$\w+|\+=`)
)

func (t *jwtText) scanPHPIssue() []findings.Finding {
	var out []findings.Finding
	for _, m := range t.onMasked(phpEncodeRe) {
		args, end := t.args(m[1] - 1)
		if end < 0 || len(args) == 0 {
			continue
		}
		txt := t.text(args[0])
		lack := false
		switch {
		case txt[0] == '[' || bytes.HasPrefix(txt, []byte("array")):
			lack = !bytes.Contains(txt, []byte("...")) && !phpExpKey.Match(txt)
		case txt[0] == '$' && bareIdentRe.Match(txt[1:]):
			name := string(txt)
			fn := t.funcStart(m[0], phpFuncRe)
			d := t.lastDecl(fn, m[0], name, "[", "array(")
			if d.literal {
				body := t.code[d.body.start:d.body.end]
				lack = !bytes.Contains(body, []byte("...")) && !phpExpKey.Match(body) &&
					!t.assignsKey(fn, m[0], name, `exp`) && !phpMergeRe.Match(t.code[fn:m[0]])
			}
		}
		if lack {
			out = append(out, t.finding(m[0], shapeIssuedNoExp))
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Ruby

var (
	rbEncodeRe = regexp.MustCompile(`\bJWT\s*\.\s*encode\b(\s*\()?`)
	rbDefRe    = regexp.MustCompile(`(?m)^\s*def\b`)
	rbExpKey   = regexp.MustCompile(`(?:^|[{,\s])exp\s*:|["']exp["']\s*(?:=>|:)|:exp\s*=>`)
)

func (t *jwtText) scanRubyIssue() []findings.Finding {
	var out []findings.Finding
	for _, m := range t.onMasked(rbEncodeRe) {
		var args []span
		if m[2] >= 0 {
			var end int
			if args, end = t.args(m[3] - 1); end < 0 {
				continue
			}
		} else {
			eol := bytes.IndexByte(t.masked[m[1]:], '\n')
			if eol < 0 {
				eol = len(t.masked) - m[1]
			}
			args = t.split(m[1], m[1]+eol)
		}
		if len(args) == 0 {
			continue
		}
		txt := t.text(args[0])
		lack := false
		switch {
		case txt[0] == '{':
			lack = !rbExpKey.Match(txt) && !bytes.Contains(txt, []byte("**"))
		case bareIdentRe.Match(txt):
			name := string(txt)
			fn := t.funcStart(m[0], rbDefRe)
			d := t.lastDecl(fn, m[0], name, "{")
			if d.literal {
				body := t.code[d.body.start:d.body.end]
				rest := t.code[d.body.end:min(len(t.code), d.body.end+80)]
				if i := bytes.IndexByte(rest, '\n'); i >= 0 {
					rest = rest[:i]
				}
				lack = !rbExpKey.Match(body) && !bytes.Contains(body, []byte("**")) && !bytes.Contains(rest, []byte("merge")) &&
					!t.assignsKey(fn, m[0], name, `exp`)
			}
		}
		if lack {
			out = append(out, t.finding(m[0], shapeIssuedNoExp))
		}
	}
	return out
}
