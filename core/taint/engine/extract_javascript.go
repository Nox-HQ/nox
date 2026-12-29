package engine

import (
	"regexp"
	"slices"
	"strings"
)

// extractJavaScript turns JS/TS logical lines into unit drafts with PER-FUNCTION
// scoping. JavaScript has no single lexically-clean function-header shape (function
// declarations, function expressions, arrow functions, class/object methods, and
// callback arrows all differ) and its bodies are brace-delimited rather than
// indented, so scoping is done by tracking BRACE DEPTH: a recognized function
// header opens a new unit whose body statements accumulate until the matching
// brace closes, then the enclosing scope resumes.
//
// WHY per-function scoping matters (F5): the previous cut merged ALL statements
// into one module unit. Merging is conservative for a MISSED split (it can only
// join a source and sink across functions — a possible false positive), and the
// concrete failure is a module-level tainted variable leaking into an unrelated
// same-named PARAMETER of another function (`const cmd = req.query` then
// `function f(cmd){ exec(cmd) }` wrongly fired). Real per-function units make each
// parameter local to its own body, so a parameter is only tainted when a caller
// actually passes a tainted argument (via the interprocedural summary pass) — not
// because an unrelated module variable shares its name.
//
// Nested functions and control blocks fold via brace depth: a function defined
// inside another opens its own unit; a non-function block (`if`, `for`, an object
// literal) just moves the depth without opening a unit. Exotic or line-wrapped
// headers a flat recognizer cannot parse degrade to the enclosing scope, which is
// the same conservative merge as before — never a hidden same-function flow.
func extractJavaScript(lines []logicalLine) []unitDraft {
	for i := range lines {
		lines[i] = rewriteInlineRequire(lines[i])
	}
	lines = expandJSOneLineBodies(lines)
	module := &unitDraft{funcName: ""}
	units := []*unitDraft{module}
	var arrows []*unitDraft // without braces

	// frame tracks an open function body: its unit and the brace depth OUTSIDE the
	// body (the depth to which the running count must return for the body to close).
	type frame struct {
		unit      *unitDraft
		openDepth int
	}
	type classFrame struct {
		name      string
		openDepth int
	}
	stack := []frame{{unit: module, openDepth: 0}}
	var classStack []classFrame
	depth := 0
	// A "use server" directive makes functions server actions, which the client
	// calls over the network with arguments it chooses: at the top of the file
	// it covers every exported function, as a function's first statement it
	// covers that function (see serverActionParams).
	serverFile := false
	sawCode := false

	for _, ll := range lines {
		trimmed := strings.TrimSpace(ll.code)
		if useServerDirective(ll.raw) {
			if !sawCode {
				serverFile = true
			} else if u := stack[len(stack)-1].unit; u != module && len(u.stmts) == 0 {
				serverActionParams(u)
			}
			continue
		}
		if trimmed == "" {
			continue
		}
		sawCode = true

		params, name, isAccessor, isHeader := jsFunctionHeaderInfo(trimmed)

		// Recognize a data-flow statement into the CURRENT (innermost) unit. A
		// function-header line carries no statement we need (its own call, e.g.
		// app.get(...), is not a sink); structural lines carry only scaffolding.
		// A function passed as an argument -- `cp.exec(cmd, (err) => {`,
		// `fs.readFile(p, function (e, d) {` -- makes the line a header, but
		// the call it is passed to is a statement of the enclosing scope:
		// `exec(cmd, callback)` is how Node runs a command.
		if isHeader {
			if call, ok := jsCallBeforeCallback(ll); ok {
				if st, ok := recognizeStatement(langJavaScript, call); ok {
					stack[len(stack)-1].unit.stmts = append(stack[len(stack)-1].unit.stmts, st)
				}
			}
		}
		// What stands on the line of its condition is a statement of its own, which may not run.
		cur, line, conditional := stack[len(stack)-1].unit, ll, false
		known := len(cur.stmts)
		if !isHeader {
			if g, ok := conditionGuard(langJavaScript, ll); ok && isJSStructuralLine(trimmed) {
				cur.guards = append(cur.guards, g)
			}
			line, conditional = behindCondition(ll)
		} else if at, _ := behindCondition(ll); isJSReturn(at) { // return xs.map((x) => {
			cur.stmts = append(cur.stmts, stmtDraft{line: ll.line, sinkArgs: map[string]sinkArgDraft{}, isReturn: true})
			known++
		}
		if st, ok := jsReturnStatement(line); ok && !isHeader {
			cur.stmts = append(cur.stmts, st)
		} else if binds, ok := jsDestructuring(line); ok && !isHeader {
			for _, b := range binds {
				if st, ok := recognizeStatement(langJavaScript, b); ok {
					st.fieldBinding = true
					cur.stmts = append(cur.stmts, st)
				}
			}
		} else if !isHeader && !isJSStructuralLine(strings.TrimSpace(line.code)) {
			if st, ok := recognizeStatement(langJavaScript, line); ok {
				cur.stmts = append(cur.stmts, st)
			}
		}
		for k := known; k < len(cur.stmts); k++ {
			cur.stmts[k].conditional = conditional
		}

		// const f = (a) => x: a function that returns x.
		if m := jsArrowReturn.FindStringSubmatchIndex(ll.code); m != nil && !isHeader {
			if st, ok := jsReturned(blankLine(ll, m[6])); ok {
				arrows = append(arrows, &unitDraft{funcName: ll.code[m[2]:m[3]], params: jsArrowParams(ll.code[m[4]:m[5]]), headerLine: ll.line, stmts: []stmtDraft{st}})
			}
		}

		openB := strings.Count(ll.code, "{")
		closeB := strings.Count(ll.code, "}")

		// A header opens its body at the CURRENT depth: push its unit before the
		// depth advances, so the body's statements (which arrive while depth exceeds
		// openDepth) land in the new unit.
		if isHeader {
			className := ""
			if len(classStack) > 0 {
				cf := classStack[len(classStack)-1]
				if depth == cf.openDepth+1 && stack[len(stack)-1].openDepth <= cf.openDepth {
					className = cf.name
				}
			}
			u := &unitDraft{funcName: name, className: className, isAccessor: isAccessor, params: params, headerLine: ll.line,
				requestBound: nestRequestBound(ll.code, ll.raw)}
			if serverFile && len(stack) == 1 && strings.HasPrefix(trimmed, "export ") {
				serverActionParams(u)
			}
			// Next.js App Router: a route handler or page receives the
			// route's dynamic segments and query as a destructured
			// `{ params }` / `{ searchParams }` argument -- request data.
			for _, m := range jsNextRouteArgs.FindAllStringSubmatch(ll.code, -1) {
				u.stmts = append(u.stmts, stmtDraft{line: ll.line, assigns: m[1],
					chains: []string{"nextjs." + m[1]}, sinkArgs: map[string]sinkArgDraft{}})
			}
			units = append(units, u)
			stack = append(stack, frame{unit: u, openDepth: depth})
		} else if clsName, isClass := jsClassHeader(trimmed); isClass {
			classStack = append(classStack, classFrame{name: clsName, openDepth: depth})
		}

		depth += openB - closeB
		if depth < 0 {
			depth = 0
		}
		// Pop every function whose body has closed (depth fell back to its open
		// level). The module frame (openDepth 0, the stack base) is never popped.
		for len(stack) > 1 && depth <= stack[len(stack)-1].openDepth {
			stack = stack[:len(stack)-1]
		}
		for len(classStack) > 0 && depth <= classStack[len(classStack)-1].openDepth {
			classStack = classStack[:len(classStack)-1]
		}
	}

	// Of two functions of one name only the last is known to a caller, so such an arrow
	// counts only if it is the one function of its name.
	named := map[string]int{}
	for _, u := range slices.Concat(units, arrows) {
		named[u.funcName]++
	}
	for _, u := range arrows {
		if named[u.funcName] == 1 {
			units = append(units, u)
		}
	}

	out := make([]unitDraft, 0, len(units))
	for _, u := range units {
		seedRequestBoundParams(u)
		out = append(out, *u)
	}
	return out
}

// jsFunctionHeader reports whether a trimmed line opens a function body and, if
// so, returns the body's positional parameter names and a best-effort function
// name (empty for an anonymous function/callback). It recognizes the forms that
// open a brace-delimited body: an arrow `(a, b) => {` / `x => {`, a function
// declaration or expression `function name(a) {`, and a class/object method
// `name(a) {`. A non-function block (`if (x) {`, `for (…) {`, an object literal
// `const o = {`) returns ok=false so it never opens a unit — only moves depth.
func jsFunctionHeader(trimmed string) (params []string, name string, ok bool) {
	params, name, _, ok = jsFunctionHeaderInfo(trimmed)
	return params, name, ok
}

func jsFunctionHeaderInfo(trimmed string) (params []string, name string, isAccessor, ok bool) {
	if !strings.HasSuffix(trimmed, "{") {
		return nil, "", false, false
	}
	body := strings.TrimSpace(trimmed[:len(trimmed)-1])
	// Arrow function: the parameters are the part before the (rightmost) `=>`.
	if idx := strings.LastIndex(body, "=>"); idx >= 0 {
		return jsArrowParams(strings.TrimSpace(body[:idx])), jsBindingName(body), false, true
	}
	// `function [name](params)` — declaration or expression.
	if kw := jsFunctionKeyword(body); kw >= 0 {
		rest := strings.TrimSpace(body[kw+len("function"):])
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "*")) // generator
		nm := ""
		if p := strings.IndexByte(rest, '('); p > 0 {
			if cand := stripJSGenerics(strings.TrimSpace(rest[:p])); isJSFuncName(cand) {
				nm = cand
			}
		}
		if nm == "" {
			nm = jsBindingName(body)
		}
		if open := strings.IndexByte(rest, '('); open >= 0 {
			if closeP := matchParen(rest, open); closeP > open {
				return parseJSParams(rest[open+1 : closeP]), nm, false, true
			}
		}
		return nil, nm, false, true
	}
	// Class/object method shorthand `name(params) {` — but never a control block.
	if mp, nm, acc, isMethod := jsMethodParamsInfo(body); isMethod {
		return mp, nm, acc, true
	}
	return nil, "", false, false
}

// expandJSOneLineBodies splits a single-line brace-bodied function, method, or
// class (`request(url) { return fetch(url); }`, `class A { request(u) { ... } }`)
// into header, inner statements, and closing `}` on the same line number so
// extractJavaScript gives it a real unit. Callbacks inside parens
// (`log(function () { ... })`) and control blocks (`if (w) { ... }`) are left
// untouched.
func expandJSOneLineBodies(lines []logicalLine) []logicalLine {
	out := make([]logicalLine, 0, len(lines))
	for _, ll := range lines {
		out = append(out, expandJSOneLine(ll)...)
	}
	return out
}

func expandJSOneLine(ll logicalLine) []logicalLine {
	if len(ll.code) != len(ll.raw) {
		return []logicalLine{ll}
	}
	// Find the first top-level `{` (outside parens and brackets).
	depth := 0
	open := -1
	for i := 0; i < len(ll.code); i++ {
		switch ll.code[i] {
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case '{':
			if depth == 0 {
				open = i
			}
		}
		if open >= 0 {
			break
		}
	}
	if open < 0 {
		return []logicalLine{ll}
	}
	closeB := matchParen(ll.code, open)
	if closeB <= open {
		return []logicalLine{ll}
	}
	// Only expand when the closing `}` ends the line (allowing trailing `;`).
	if tail := strings.TrimSpace(ll.code[closeB+1:]); tail != "" && tail != ";" {
		return []logicalLine{ll}
	}
	head := strings.TrimSpace(ll.code[:open+1])
	_, _, _, isFn := jsFunctionHeaderInfo(head)
	_, isCls := jsClassHeader(head)
	if !isFn && !isCls {
		return []logicalLine{ll}
	}
	header := logicalLine{line: ll.line, code: ll.code[:open+1], raw: ll.raw[:open+1]}
	inner := logicalLine{line: ll.line, code: ll.code[open+1 : closeB], raw: ll.raw[open+1 : closeB]}
	parts := splitSemicolons([]logicalLine{inner})
	out := make([]logicalLine, 0, len(parts)+2)
	out = append(out, header)
	if isCls {
		for _, p := range parts {
			out = append(out, expandJSOneLine(p)...)
		}
	} else {
		out = append(out, parts...)
	}
	out = append(out, logicalLine{line: ll.line, code: "}", raw: "}"})
	return out
}

// jsClassHeader reports whether trimmed opens a JS/TS class body and returns
// its class name (`class Client {`, `export class Client extends Base {`,
// `const Client = class {`).
var (
	jsClassDeclRe = regexp.MustCompile(`^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b.*\{$`)
	jsClassExprRe = regexp.MustCompile(`^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:[^=]+)?\s*=\s*(?:abstract\s+)?class\b.*\{$`)
)

func jsClassHeader(trimmed string) (string, bool) {
	if !strings.HasSuffix(trimmed, "{") || !strings.Contains(trimmed, "class") {
		return "", false
	}
	if m := jsClassDeclRe.FindStringSubmatch(trimmed); m != nil {
		return m[1], true
	}
	if m := jsClassExprRe.FindStringSubmatch(trimmed); m != nil {
		return m[1], true
	}
	return "", false
}

// jsFunctionKeyword returns the index of the `function` keyword in body when it
// appears as a whole word, or -1. It avoids matching an identifier that merely
// contains the substring (e.g. `myfunction`).
func jsFunctionKeyword(body string) int {
	i := strings.Index(body, "function")
	if i < 0 {
		return -1
	}
	if i > 0 && isIdentPart(body[i-1]) {
		return -1
	}
	after := i + len("function")
	if after < len(body) && isIdentPart(body[after]) {
		return -1
	}
	return i
}

// jsArrowParams extracts the parameter names from the left side of an arrow. The
// left is either a parenthesized list (possibly preceded by a binding/callback
// prefix like `const f = ` or `app.get('/x', `) whose LAST parenthesized group is
// the parameter list, or a single bare identifier (`x =>`).
func jsArrowParams(left string) []string {
	left = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(left), "async"))
	if strings.HasSuffix(left, ")") {
		if open := matchOpenParenFromEnd(left); open >= 0 {
			return parseJSParams(left[open+1 : len(left)-1])
		}
		return nil
	}
	if fields := strings.Fields(left); len(fields) > 0 {
		if last := fields[len(fields)-1]; isSimpleIdent(last) {
			return []string{last}
		}
	}
	return nil
}

// jsMethodParams recognizes a method-shorthand header `name(params)` (with
// optional async/static/get/set/generator modifiers) and returns its params and
// name. It requires a single simple-identifier method name that is not a control
// keyword, so `if (x)`, `for (…)`, `while (…)`, `switch (x)`, `catch (e)` are
// rejected (isSimpleIdent already excludes keywords).
func jsMethodParams(body string) (params []string, name string, ok bool) {
	params, name, _, ok = jsMethodParamsInfo(body)
	return params, name, ok
}

func jsMethodParamsInfo(body string) (params []string, name string, isAccessor, ok bool) {
	// Find the parameter list `(...)` at angle-bracket depth 0, allowing an
	// optional TypeScript return type `: ReturnType` after `)`.
	open := -1
	angle := 0
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '<':
			angle++
		case '>':
			if angle > 0 {
				angle--
			}
		case '(':
			if angle == 0 {
				open = i
			}
		}
		if open >= 0 {
			break
		}
	}
	if open <= 0 {
		return nil, "", false, false
	}
	closeP := matchParen(body, open)
	if closeP <= open {
		return nil, "", false, false
	}
	if after := strings.TrimSpace(body[closeP+1:]); after != "" && !strings.HasPrefix(after, ":") {
		return nil, "", false, false
	}
	name = stripJSGenerics(strings.TrimSpace(body[:open]))
	// A modifier is a whole word before the name. Trimming it as a bare
	// prefix named `getUser(id) {` "User" and `settings() {` "tings".
	for stripped := true; stripped; {
		stripped = false
		for _, mod := range []string{"async ", "static ", "get ", "set ", "public ", "private ", "protected ", "override ", "*"} {
			if rest, ok := strings.CutPrefix(name, mod); ok {
				if mod == "get " || mod == "set " {
					isAccessor = true
				}
				name, stripped = strings.TrimSpace(rest), true
			}
		}
	}
	if !isJSFuncName(name) {
		return nil, "", false, false
	}
	return parseJSParams(body[open+1 : closeP]), name, isAccessor, true
}

// stripJSGenerics drops a trailing `<...>` type parameter list from a JS/TS
// function or method name (`request<T>` -> `request`).
func stripJSGenerics(name string) string {
	if !strings.HasSuffix(name, ">") {
		return name
	}
	depth := 0
	for i := len(name) - 1; i >= 0; i-- {
		switch name[i] {
		case '>':
			depth++
		case '<':
			depth--
			if depth == 0 {
				return strings.TrimSpace(name[:i])
			}
		}
	}
	return name
}

// isJSFuncName reports whether s can name a JavaScript function or method.
// isSimpleIdent refuses `get` and `set`, Swift's accessor keywords, and in
// JavaScript both are ordinary names: `export function get(url) {`.
func isJSFuncName(s string) bool {
	return isSimpleIdent(s) || s == "get" || s == "set"
}

// jsBindingName returns the variable a function/arrow is assigned to, so an
// arrow-or-function-expression helper bound to a name (`const run = (c) => {`,
// `handler = function (req) {`) still resolves for the interprocedural pass.
// Returns "" when there is no simple binding target.
func jsBindingName(body string) string {
	eq := jsTopLevelAssign(body)
	if eq < 0 {
		return ""
	}
	left := strings.TrimSpace(body[:eq])
	left = stripDeclKeyword(left)
	if isSimpleIdent(left) {
		return left
	}
	return ""
}

// jsTopLevelAssign returns the index of a single top-level `=` that is a binding
// (not part of `==`, `=>`, `<=`, `>=`, `!=`) and not inside brackets, or -1.
func jsTopLevelAssign(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if depth != 0 {
				continue
			}
			if i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '>') {
				i++
				continue
			}
			if i > 0 {
				switch s[i-1] {
				case '=', '!', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^':
					continue
				}
			}
			return i
		}
	}
	return -1
}

// parseJSParams splits a JS/TS parameter list into bare positional parameter
// names in order, stripping `...rest` markers, default values (`x = 1`), and TS
// type annotations (`x: string`). A destructuring pattern (`{a, b}` / `[a, b]`)
// binds no single tracked name and is skipped (fail safe: a missed parameter only
// weakens a summary, never fabricates a flow).
func parseJSParams(inner string) []string {
	parts := splitTopLevelArgs(inner)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		p = strings.TrimSpace(strings.TrimPrefix(p, "..."))
		if i := strings.IndexAny(p, "=:"); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if isSimpleIdent(p) {
			out = append(out, p)
		}
	}
	return out
}

// matchOpenParenFromEnd returns the index of the '(' matching the ')' that ends s
// (s must end with ')'), or -1 if unbalanced. It scans right-to-left so a prefix
// before the parameter group (a binding or a callback receiver) is ignored.
func matchOpenParenFromEnd(s string) int {
	depth := 0
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// isJSStructuralLine reports whether a line is block/scaffolding whose header
// identifiers (control keywords, a lone brace) must not be read as a data-flow
// statement. Function headers are handled separately by jsFunctionHeader; this
// keeps a control block or closing brace from being mistaken for a statement.
func isJSStructuralLine(trimmed string) bool {
	switch trimmed {
	case "{", "}", "})", "});", "};":
		return true
	}
	for _, kw := range []string{"if ", "if(", "for ", "for(",
		"while ", "while(", "switch ", "switch(", "class ", "return ", "else"} {
		if strings.HasPrefix(trimmed, kw) {
			return true
		}
	}
	return false
}

// jsNextRouteArgs finds `params` / `searchParams` destructured from a
// function's parameters: `GET(req, { params })`, `Page({ params,
// searchParams })`.
var jsNextRouteArgs = regexp.MustCompile(`[{,]\s*(params|searchParams)\s*[,}:]`)

// jsInlineRequire matches `require("mod")` in the raw view; the module name
// is a string literal, blanked in the code view.
var jsInlineRequire = regexp.MustCompile(`\brequire\s*\(\s*["']([A-Za-z_$][\w$]*)["']\s*\)`)

// rewriteInlineRequire replaces `require("child_process")` with the module
// name, right-aligned in the same span, in both views: an inline require
// then reads as the module, so `require("child_process").exec(cmd)` is the
// catalog's child_process.exec. Only a module whose name is an identifier is
// rewritten; the span keeps its length, so the views stay aligned.
func rewriteInlineRequire(ll logicalLine) logicalLine {
	if len(ll.raw) != len(ll.code) || !strings.Contains(ll.code, "require") {
		return ll
	}
	locs := jsInlineRequire.FindAllStringSubmatchIndex(ll.raw, -1)
	if locs == nil {
		return ll
	}
	code, raw := []byte(ll.code), []byte(ll.raw)
	for _, m := range locs {
		if !strings.HasPrefix(ll.code[m[0]:], "require") {
			continue // the match is inside a string or comment
		}
		name := ll.raw[m[2]:m[3]]
		span := m[1] - m[0]
		repl := strings.Repeat(" ", span-len(name)) + name
		copy(code[m[0]:m[1]], repl)
		copy(raw[m[0]:m[1]], repl)
	}
	return logicalLine{line: ll.line, code: string(code), raw: string(raw)}
}

// jsReturnStatement recognizes `return <expr>` as a statement whose returns
// are the expression's variables, keeping the calls in it. A return was listed
// as scaffolding since the JavaScript engine's first version, so every sink
// written as a return value was skipped: `return res.send(q)`, `return
// res.status(400).json(...)`, `return db.query(sql)` -- the ordinary way to
// end an Express handler. A bare `return` and a return of a function
// expression are not statements.
func jsReturnStatement(ll logicalLine) (stmtDraft, bool) {
	if !isJSReturn(ll) {
		return stmtDraft{}, false
	}
	kw := strings.Index(ll.code, "return")
	inner := logicalLine{line: ll.line, code: blankRange(ll.code, kw, kw+len("return")), raw: ll.raw}
	if len(ll.raw) == len(ll.code) {
		inner.raw = blankRange(ll.raw, kw, kw+len("return"))
	}
	return jsReturned(inner)
}

func isJSReturn(ll logicalLine) bool {
	rest, ok := strings.CutPrefix(strings.TrimSpace(ll.code), "return")
	return ok && (rest == "" || !isIdentPart(rest[0]))
}

// jsReturned is the statement that returns the expression of a line.
func jsReturned(ll logicalLine) (stmtDraft, bool) {
	st, ok := recognizeStatement(langJavaScript, ll)
	if !ok { // nothing, or a fixed value
		return stmtDraft{line: ll.line, sinkArgs: map[string]sinkArgDraft{}, isReturn: true}, true
	}
	st.assigns = ""
	st.returns = append([]string(nil), st.reads...)
	st.isReturn = true
	return st, true
}

// jsArrowReturn is an arrow function without braces that has a name: its name, its
// parameters and what it returns. One that returns a function is not meant.
var jsArrowReturn = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\b\s*)?(\([^()]*\)|\w+)(?:\s*:[^=]*)?\s*=>\s*([^\s{][^=]*(?:=[^>][^=]*)*)$`)

// behindCondition is the statement that stands on the line of its condition, if (w) f(x), or
// else { f(x); }, or case w: f(x), with all before it blanked.
func behindCondition(ll logicalLine) (logicalLine, bool) {
	rest := strings.TrimLeft(ll.code, " \t}")
	found := false
	for {
		word := rest
		if end := strings.IndexFunc(rest, func(c rune) bool { return c > 0x7f || !isIdentPart(byte(c)) }); end >= 0 {
			word = rest[:end]
		}
		behind := strings.TrimSpace(rest[len(word):])
		switch word {
		case "else", "do", "try", "finally":
		case "case", "default":
			at := strings.Index(behind, ":")
			if at < 0 || strings.Contains(behind[:at], "?") {
				return ll, false
			}
			behind = strings.TrimSpace(behind[at+1:])
		case "if", "for", "while", "catch":
			if !strings.HasPrefix(behind, "(") {
				return ll, false
			}
			_, end := balancedArgs(behind, 0)
			behind = strings.TrimSpace(behind[end:])
		default:
			if !found || rest == "" || rest == ";" {
				return ll, false
			}
			at := strings.LastIndex(ll.code, rest)
			ll = blankLine(ll, at)
			if inner, ok := strings.CutPrefix(rest, "{"); ok { // a block, or its beginning
				if strings.Trim(inner, " \t;}") == "" {
					return ll, false
				}
				ll = blankLine(ll, at+1)
				if last := strings.LastIndex(ll.code, "}"); last >= 0 && strings.HasSuffix(inner, "}") {
					ll.code, ll.raw = blankRange(ll.code, last, last+1), blankRange(ll.raw, last, last+1)
				}
			}
			return ll, true
		}
		rest, found = behind, true
	}
}

// jsDestructuring expands `const { a, b: c, ...rest } = expr` and
// `[x, y] = expr` into one assignment per bound name, each from the whole
// right-hand side. The recognizer takes only a bare name as an assignment
// target, so destructuring bound nothing and the taint stopped there --
// `const { name } = req.body`, the ordinary Express idiom, and
// `const { file } = await params` in a Next.js route. Each name gets the
// whole value's taint: element-insensitive, as containers are elsewhere.
func jsDestructuring(ll logicalLine) ([]logicalLine, bool) {
	code := ll.code
	lead := len(code) - len(strings.TrimLeft(code, " \t"))
	i := lead
	for _, kw := range []string{"const ", "let ", "var "} {
		if strings.HasPrefix(code[i:], kw) {
			i += len(kw)
			break
		}
	}
	for i < len(code) && (code[i] == ' ' || code[i] == '\t') {
		i++
	}
	if i >= len(code) || (code[i] != '{' && code[i] != '[') {
		return nil, false
	}
	closing := matchParen(code, i)
	if closing < 0 {
		return nil, false
	}
	eq := closing + 1
	for eq < len(code) && (code[eq] == ' ' || code[eq] == '\t') {
		eq++
	}
	if eq >= len(code) || code[eq] != '=' || (eq+1 < len(code) && (code[eq+1] == '=' || code[eq+1] == '>')) {
		return nil, false
	}
	names := jsPatternNames(code[i+1 : closing])
	if len(names) == 0 {
		return nil, false
	}
	rhsCode := code[eq+1:]
	rhsRaw := rhsCode
	if len(ll.raw) == len(code) {
		rhsRaw = ll.raw[eq+1:]
	}
	// The first name is bound from the value, the rest from the first: the
	// right-hand side's calls run once, as written. Copying it per name made
	// each copy a separate evaluation, so a sink in it was reached once per
	// bound name -- and a later copy read what an earlier one had bound.
	out := make([]logicalLine, 0, len(names))
	out = append(out, logicalLine{line: ll.line, code: names[0] + " =" + rhsCode, raw: names[0] + " =" + rhsRaw})
	for _, n := range names[1:] {
		out = append(out, logicalLine{line: ll.line, code: n + " = " + names[0], raw: n + " = " + names[0]})
	}
	return out, true
}

// jsPatternNames returns the names a destructuring pattern binds: a key, the
// alias after `key:`, a `...rest`, and the names of nested patterns; defaults
// (`= value`) are not names.
func jsPatternNames(pattern string) []string {
	var out []string
	for _, part := range splitTopLevel(pattern, ',') {
		part = strings.TrimSpace(part)
		if eq := topLevelKeyword(part, "="); eq >= 0 {
			part = strings.TrimSpace(part[:eq])
		}
		part = strings.TrimPrefix(part, "...")
		if colon := topLevelKeyword(part, ":"); colon >= 0 {
			part = strings.TrimSpace(part[colon+1:])
		}
		if part == "" {
			continue
		}
		if part[0] == '{' || part[0] == '[' {
			if end := matchParen(part, 0); end > 0 {
				out = append(out, jsPatternNames(part[1:end])...)
			}
			continue
		}
		if isSimpleIdent(part) {
			out = append(out, part)
		}
	}
	return out
}

// splitTopLevel splits s on sep outside brackets.
func splitTopLevel(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// jsCallBeforeCallback returns the call a function-expression argument is
// passed to, cut where the function begins and closed: `c = cp.exec(cmd,
// opts, function (err) {` -> `c = cp.exec(cmd, opts, )`. ok is false when
// the function is not inside an open call.
func jsCallBeforeCallback(ll logicalLine) (logicalLine, bool) {
	code := ll.code
	start := -1
	if k := strings.LastIndex(code, "function"); k >= 0 {
		start = k
	} else if arrow := strings.LastIndex(code, "=>"); arrow >= 0 {
		j := arrow - 1
		for j >= 0 && (code[j] == ' ' || code[j] == '\t') {
			j--
		}
		switch {
		case j >= 0 && code[j] == ')':
			depth := 0
			for ; j >= 0; j-- {
				if code[j] == ')' {
					depth++
				} else if code[j] == '(' {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			start = j
		case j >= 0 && isIdentPart(code[j]):
			for j >= 0 && isIdentPart(code[j]) {
				j--
			}
			start = j + 1
		}
		// `async (x) =>` / `async x =>`
		if pre := strings.TrimRight(code[:max(start, 0)], " \t"); strings.HasSuffix(pre, "async") {
			start = len(pre) - len("async")
		}
	}
	if start <= 0 {
		return logicalLine{}, false
	}
	prefix := code[:start]
	if strings.Count(prefix, "(") <= strings.Count(prefix, ")") {
		return logicalLine{}, false
	}
	raw := ll.raw
	if len(raw) != len(code) {
		raw = code
	}
	return logicalLine{line: ll.line, code: prefix + ")", raw: raw[:start] + ")"}, true
}
