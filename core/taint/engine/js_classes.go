package engine

import (
	"bytes"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// JavaScript and TypeScript own-class `request` resolution (#1609).
//
// The JS taint catalog lists bare `request` as an SSRF sink (TAINT-006) so that
// `request(url)`, `http.request(url)`, `https.request(url)` and HTTP clients
// held in variables (`client.request(url)`) are all matched by suffix. When a
// project defines its own class in the same file with a `request` method that
// makes no HTTP call (e.g. an RPC or stdio client), calling `client.request(...)`
// on an instance of that class was falsely reported as SSRF.
//
// This file resolves, in linear time over the comment- and string-masked source,
// when a `<recv>.request(...)` call is provably invoked on an instance of a
// class declared in the same file whose `request` method was extracted into a
// taint unit. Such calls are marked in stmtDraft.ownMethods with the owning
// class name so that:
//   - the catalog sink check skips the generic `request` HTTP sink, and
//   - the interprocedural pass resolves the call directly to that class's own
//     `request` summary — so an own class whose `request` method forwards its
//     argument to `fetch`, `http.request`, `request`, etc. still reports
//     TAINT-006, while one that sends nothing stays quiet.
//
// Fail-open invariant: a call is marked as an own method ONLY when the receiver
// is provably an instance of an unambiguous same-file class whose `request`
// method body was actually extracted. Bare `request(url)`, `http.request(url)`,
// clients in variables, untyped parameters, shadowed or reassigned variables,
// imported classes, and getters/fields remain catalog sinks.

type jsTokKind uint8

const (
	jsTokIdent jsTokKind = iota
	jsTokPunct
	jsTokOther
)

type jsTok struct {
	kind    jsTokKind
	text    string
	off     int
	line    int
	newLine bool // true if at least one '\n' preceded this token
}

// jsTokenize scans comment- and string-masked JS/TS bytes in a single O(N) pass.
func jsTokenize(masked []byte) []jsTok {
	n := len(masked)
	toks := make([]jsTok, 0, n/6)
	line := 1
	sawNL := false
	i := 0
	for i < n {
		c := masked[i]
		if c == '\n' {
			line++
			sawNL = true
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			i++
			continue
		}
		if isJSIdentStart(c) {
			start := i
			i++
			for i < n && isJSIdentPart(masked[i]) {
				i++
			}
			toks = append(toks, jsTok{kind: jsTokIdent, text: string(masked[start:i]), off: start, line: line, newLine: sawNL})
			sawNL = false
			continue
		}
		// Two-character operators relevant to JS/TS syntax.
		if i+1 < n {
			two := string(masked[i : i+2])
			switch two {
			case "=>", "?.", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&&", "||", "??":
				toks = append(toks, jsTok{kind: jsTokPunct, text: two, off: i, line: line, newLine: sawNL})
				sawNL = false
				i += 2
				continue
			}
		}
		switch c {
		case '{', '}', '(', ')', '[', ']', '.', ',', ';', ':', '=', '<', '>', '|', '&', '?', '!', '*':
			toks = append(toks, jsTok{kind: jsTokPunct, text: string(c), off: i, line: line, newLine: sawNL})
			sawNL = false
			i++
		default:
			toks = append(toks, jsTok{kind: jsTokOther, text: string(c), off: i, line: line, newLine: sawNL})
			sawNL = false
			i++
		}
	}
	return toks
}

func isJSIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}

func isJSIdentPart(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

// jsClassDecl describes one class declaration or named class expression in a file.
type jsClassDecl struct {
	name      string
	superName string // bare superclass name in `extends Base`, or "" if none/qualified
	openOff   int    // byte offset of opening '{'
	fields    map[string]*jsVarBinding
}

// jsOwnClassNames returns the set of class names declared in content (JS/TS).
// Used by receivers.go so that `new Client(...)` of a same-file class is not
// mistaken for a third-party SQL driver like `pg.Client`.
func jsOwnClassNames(content []byte) map[string]bool {
	if !bytes.Contains(content, []byte("class")) {
		return nil
	}
	masked := lexctx.MaskNonCode(lexctx.LangJavaScript, content)
	toks := jsTokenize(masked)
	classes := jsParseClasses(toks)
	if len(classes) == 0 {
		return nil
	}
	out := make(map[string]bool, len(classes))
	for _, c := range classes {
		if c.name != "" {
			out[c.name] = true
		}
	}
	return out
}

// jsParseClasses finds every class declaration and class expression in toks in
// a single linear pass.
func jsParseClasses(toks []jsTok) []*jsClassDecl {
	var classes []*jsClassDecl
	n := len(toks)
	for i := 0; i < n; i++ {
		t := toks[i]
		if t.kind != jsTokIdent || t.text != "class" {
			continue
		}
		// Reject member access `obj.class` and object key `{ class: ... }`.
		if i > 0 && toks[i-1].kind == jsTokPunct && toks[i-1].text == "." {
			continue
		}
		if i+1 < n && toks[i+1].kind == jsTokPunct && toks[i+1].text == ":" {
			continue
		}

		// Determine class name: either `class Name` or `const Name = class`.
		name := ""
		j := i + 1
		if j < n && toks[j].kind == jsTokIdent && toks[j].text != "extends" && toks[j].text != "implements" {
			name = toks[j].text
			j++
		}
		// For `const Outer = class Inner {` or `const Outer = class {`, prefer Outer.
		if assigned := jsAssignedClassName(toks, i); assigned != "" {
			name = assigned
		}
		// Skip optional TypeScript generic parameters `class Foo<T>`.
		if j < n && toks[j].kind == jsTokPunct && toks[j].text == "<" {
			j = jsSkipAngles(toks, j)
		}
		superName := ""
		if j < n && toks[j].kind == jsTokIdent && toks[j].text == "extends" {
			j++
			if j < n && toks[j].kind == jsTokIdent {
				cand := toks[j].text
				// Bare superclass name only: reject `extends pkg.Base` or `extends mix(Base)`.
				if j+1 >= n || toks[j+1].kind != jsTokPunct || (toks[j+1].text != "." && toks[j+1].text != "(") {
					superName = cand
				}
			}
		}
		// Advance to the class body's opening '{'.
		openIdx := -1
		for k := j; k < n; k++ {
			if toks[k].kind == jsTokPunct {
				if toks[k].text == "{" {
					openIdx = k
					break
				}
				if toks[k].text == ";" {
					break
				}
			}
		}
		if openIdx < 0 {
			continue
		}
		classes = append(classes, &jsClassDecl{
			name:      name,
			superName: superName,
			openOff:   toks[openIdx].off,
			fields:    map[string]*jsVarBinding{},
		})
		i = openIdx
	}
	return classes
}

// jsAssignedClassName checks if toks[classIdx] is the RHS of `const/let/var Name = [abstract] class`.
func jsAssignedClassName(toks []jsTok, classIdx int) string {
	k := classIdx - 1
	if k >= 0 && toks[k].kind == jsTokIdent && toks[k].text == "abstract" {
		k--
	}
	if k < 1 || toks[k].kind != jsTokPunct || toks[k].text != "=" {
		return ""
	}
	// Walk back past optional TS type annotation `: Type` to find the variable name.
	nameIdx := k - 1
	// Simple form: `const Name = class`
	if nameIdx >= 1 && toks[nameIdx].kind == jsTokIdent {
		if decl := toks[nameIdx-1]; decl.kind == jsTokIdent && (decl.text == "const" || decl.text == "let" || decl.text == "var") {
			return toks[nameIdx].text
		}
	}
	return ""
}

// jsSkipAngles advances past a balanced `<...>` generic parameter list starting
// at toks[i] == "<". If unbalanced, returns i+1 so scanning never stalls.
func jsSkipAngles(toks []jsTok, i int) int {
	depth := 0
	for k := i; k < len(toks); k++ {
		if toks[k].kind == jsTokPunct {
			switch toks[k].text {
			case "<":
				depth++
			case ">":
				depth--
				if depth == 0 {
					return k + 1
				}
			case "{", ";":
				return i + 1
			}
		}
	}
	return i + 1
}

// jsSkipBalanced advances past a balanced bracket group `( )`, `[ ]`, `{ }`
// starting at toks[i], returning the index just after the matching closer.
func jsSkipBalanced(toks []jsTok, i int, openTok, closeTok string) int {
	if i >= len(toks) || toks[i].kind != jsTokPunct || toks[i].text != openTok {
		return i
	}
	depth := 0
	for k := i; k < len(toks); k++ {
		if toks[k].kind == jsTokPunct {
			switch toks[k].text {
			case openTok:
				depth++
			case closeTok:
				depth--
				if depth == 0 {
					return k + 1
				}
			}
		}
	}
	return len(toks)
}

// jsVarBinding records what is known about a variable or class field within one scope.
type jsVarBinding struct {
	className string // unambiguous own class name, or ""
	declLine  int
	isConst   bool
	isVar     bool
	uninit    bool // declared without initializer (`let client;`), awaiting first assignment
	invalid   bool // bound or assigned to something other than a single own class
}

func (b *jsVarBinding) assign(cls string) {
	if cls == "" {
		b.className = ""
		b.uninit = false
		b.invalid = true
		return
	}
	if b.invalid {
		return
	}
	if b.uninit {
		b.className = cls
		b.uninit = false
		return
	}
	if b.className != cls {
		b.className = ""
		b.invalid = true
	}
}

type jsScope struct {
	parent   *jsScope
	children []*jsScope
	fromLine int
	toLine   int
	isModule bool
	isFunc   bool
	funcName string
	cls      *jsClassDecl // non-nil when this scope is a class body
	vars     map[string]*jsVarBinding
}

func (s *jsScope) enclosingFuncOrModule() *jsScope {
	for p := s; p != nil; p = p.parent {
		if p.isFunc || p.isModule {
			return p
		}
	}
	return s
}

func (s *jsScope) enclosingClass() *jsClassDecl {
	for p := s; p != nil; p = p.parent {
		if p.cls != nil {
			return p.cls
		}
	}
	return nil
}

func (s *jsScope) lookupVar(name string) *jsVarBinding {
	for p := s; p != nil; p = p.parent {
		if b, ok := p.vars[name]; ok {
			return b
		}
	}
	return nil
}

type jsPendingParam struct {
	name      string
	className string // exact TS type annotation if in ownRequestClasses, else ""
	line      int
	isProp    bool // TypeScript constructor parameter property (`private client: Client`)
}

// applyJSOwnRequests marks `.request` calls on receivers provably holding an
// instance of a same-file class whose `request` method was extracted.
func applyJSOwnRequests(drafts []unitDraft, content []byte) {
	if !bytes.Contains(content, []byte("class")) || !bytes.Contains(content, []byte("request")) {
		return
	}
	extractedReq := map[string]bool{}
	for i := range drafts {
		d := &drafts[i]
		if d.className != "" && d.funcName == "request" && !d.isAccessor {
			extractedReq[d.className] = true
		}
	}
	if len(extractedReq) == 0 {
		return
	}

	masked := lexctx.MaskNonCode(lexctx.LangJavaScript, content)
	toks := jsTokenize(masked)
	classes := jsParseClasses(toks)
	if len(classes) == 0 {
		return
	}

	// Only unambiguous same-file classes participate.
	classCount := map[string]int{}
	for _, c := range classes {
		if c.name != "" {
			classCount[c.name]++
		}
	}
	byName := map[string]*jsClassDecl{}
	classByOpen := map[int]*jsClassDecl{}
	for _, c := range classes {
		classByOpen[c.openOff] = c
		if c.name != "" && classCount[c.name] == 1 {
			byName[c.name] = c
		}
	}

	// Resolve owning class for each unambiguous class (direct or via same-file extends).
	ownRequestClasses := map[string]string{}
	for name, c := range byName {
		if extractedReq[name] {
			ownRequestClasses[name] = name
			continue
		}
		visited := map[string]bool{name: true}
		for sup := c.superName; sup != "" && !visited[sup]; {
			visited[sup] = true
			parent := byName[sup]
			if parent == nil {
				break
			}
			if extractedReq[parent.name] {
				ownRequestClasses[name] = parent.name
				break
			}
			sup = parent.superName
		}
	}
	if len(ownRequestClasses) == 0 {
		return
	}

	root := jsBuildScopes(toks, classByOpen, ownRequestClasses)

	for i := range drafts {
		d := &drafts[i]
		for j := range d.stmts {
			st := &d.stmts[j]
			for _, call := range st.calls {
				recv, ok := strings.CutSuffix(call, ".request")
				if !ok || recv == "" {
					continue
				}
				owner := jsResolveOwnRequest(root, ownRequestClasses, d.headerLine, d.funcName, st.line, recv)
				if owner == "" {
					continue
				}
				if st.ownMethods == nil {
					st.ownMethods = map[string]string{}
				}
				st.ownMethods[call] = owner
			}
		}
	}
}

// jsBuildScopes builds the lexical scope tree and variable/field bindings for
// toks in a single linear pass.
func jsBuildScopes(toks []jsTok, classByOpen map[int]*jsClassDecl, ownRequestClasses map[string]string) *jsScope {
	lastLine := 1
	if len(toks) > 0 {
		lastLine = toks[len(toks)-1].line
	}
	root := &jsScope{
		fromLine: 1,
		toLine:   lastLine,
		isModule: true,
		vars:     map[string]*jsVarBinding{},
	}
	cur := root
	var pendingParams []jsPendingParam
	pendingFunc := false
	pendingFuncName := ""
	// Track open parens so we know whether we are inside a `for (...)` header
	// or parameter list rather than a top-level statement.
	parenDepth := 0
	forHeaderDepth := -1

	bindVar := func(target *jsScope, name, cls string, line int, isConst, isVar, uninit bool) {
		if name == "" {
			return
		}
		if existing, ok := target.vars[name]; ok {
			if uninit {
				return
			}
			existing.assign(cls)
			return
		}
		target.vars[name] = &jsVarBinding{
			className: cls,
			declLine:  line,
			isConst:   isConst,
			isVar:     isVar,
			uninit:    uninit,
			invalid:   cls == "" && !uninit,
		}
	}

	recordField := func(cls *jsClassDecl, field, valCls string, line int, uninit bool) {
		if cls == nil || field == "" {
			return
		}
		if existing, ok := cls.fields[field]; ok {
			if uninit {
				return
			}
			existing.assign(valCls)
			return
		}
		cls.fields[field] = &jsVarBinding{
			className: valCls,
			declLine:  line,
			uninit:    uninit,
			invalid:   valCls == "" && !uninit,
		}
	}

	pushChild := func(fromLine int, isFunc bool, funcName string, cls *jsClassDecl) *jsScope {
		child := &jsScope{
			parent:   cur,
			fromLine: fromLine,
			isFunc:   isFunc,
			funcName: funcName,
			cls:      cls,
			vars:     map[string]*jsVarBinding{},
		}
		cur.children = append(cur.children, child)
		return child
	}

	n := len(toks)
	for i := 0; i < n; i++ {
		t := toks[i]

		// Brace handling: open/close scopes.
		if t.kind == jsTokPunct {
			switch t.text {
			case "(":
				parenDepth++
				continue
			case ")":
				if parenDepth > 0 {
					parenDepth--
				}
				if forHeaderDepth >= 0 && parenDepth < forHeaderDepth {
					forHeaderDepth = -1
				}
				continue
			case "{":
				if cls, ok := classByOpen[t.off]; ok {
					cur = pushChild(t.line, false, "", cls)
					pendingParams = nil
					pendingFunc = false
					pendingFuncName = ""
					continue
				}
				child := pushChild(t.line, pendingFunc, pendingFuncName, nil)
				for _, p := range pendingParams {
					bindVar(child, p.name, p.className, p.line, false, false, false)
				}
				pendingParams = nil
				pendingFunc = false
				pendingFuncName = ""
				cur = child
				continue
			case "}":
				if cur.parent != nil {
					cur.toLine = t.line
					cur = cur.parent
				}
				continue
			case "=>":
				params := jsArrowParamsBefore(toks, i, ownRequestClasses)
				if i+1 < n && toks[i+1].kind == jsTokPunct && toks[i+1].text == "{" {
					pendingParams = params
					pendingFunc = true
					pendingFuncName = ""
				} else if len(params) > 0 {
					// Brace-less arrow: create a child scope covering its expression.
					endIdx := jsArrowExprEnd(toks, i+1)
					endTok := toks[min(endIdx, n-1)]
					child := pushChild(t.line, true, "", nil)
					child.toLine = endTok.line
					for _, p := range params {
						bindVar(child, p.name, p.className, p.line, false, false, false)
					}
				}
				continue
			}
		}

		// Imports shadow any same-named variable at module scope.
		if t.kind == jsTokIdent && t.text == "import" && (i == 0 || toks[i-1].text != ".") {
			next := jsBindImportNames(toks, i, func(name string, line int) {
				bindVar(root, name, "", line, true, false, false)
			})
			i = next - 1
			continue
		}

		// `for (` header: variables declared inside belong to the loop's body scope.
		if t.kind == jsTokIdent && t.text == "for" && (i == 0 || toks[i-1].text != ".") {
			j := i + 1
			if j < n && toks[j].kind == jsTokIdent && toks[j].text == "await" {
				j++
			}
			if j < n && toks[j].kind == jsTokPunct && toks[j].text == "(" {
				forHeaderDepth = parenDepth + 1
			}
			continue
		}

		// `catch (e)` binds `e` in the catch block scope.
		if t.kind == jsTokIdent && t.text == "catch" && (i == 0 || toks[i-1].text != ".") {
			if i+1 < n && toks[i+1].kind == jsTokPunct && toks[i+1].text == "(" {
				endP := jsSkipBalanced(toks, i+1, "(", ")")
				pendingParams = jsParseParamSlice(toks[i+2:max(i+2, endP-1)], ownRequestClasses)
				pendingFunc = false
				pendingFuncName = ""
				i = endP - 1
			}
			continue
		}

		// `function [name](params)` binds params in the function body scope.
		if t.kind == jsTokIdent && t.text == "function" && (i == 0 || toks[i-1].text != ".") {
			j := i + 1
			if j < n && toks[j].kind == jsTokPunct && toks[j].text == "*" {
				j++
			}
			fnName := ""
			if j < n && toks[j].kind == jsTokIdent {
				fnName = toks[j].text
				j++
			}
			if j < n && toks[j].kind == jsTokPunct && toks[j].text == "<" {
				j = jsSkipAngles(toks, j)
			}
			if j < n && toks[j].kind == jsTokPunct && toks[j].text == "(" {
				endP := jsSkipBalanced(toks, j, "(", ")")
				pendingParams = jsParseParamSlice(toks[j+1:max(j+1, endP-1)], ownRequestClasses)
				pendingFunc = true
				pendingFuncName = fnName
				i = endP - 1
			}
			continue
		}

		// Variable declarations: `const`, `let`, `var`.
		if t.kind == jsTokIdent && (t.text == "const" || t.text == "let" || t.text == "var") && (i == 0 || toks[i-1].text != ".") {
			isConst := t.text == "const"
			isVar := t.text == "var"
			inFor := forHeaderDepth >= 0 && parenDepth == forHeaderDepth
			next := jsParseVarDecl(toks, i+1, cur, ownRequestClasses, func(name, cls string, line int, uninit bool) {
				if inFor {
					pendingParams = append(pendingParams, jsPendingParam{name: name, className: cls, line: line})
					return
				}
				target := cur
				if isVar {
					target = cur.enclosingFuncOrModule()
				}
				bindVar(target, name, cls, line, isConst, isVar, uninit)
			})
			i = next - 1
			continue
		}

		// Direct class body members: methods and field declarations.
		if cur.cls != nil && parenDepth == 0 && t.kind == jsTokIdent {
			if params, fnName, afterParen, isMethod := jsTryClassMethod(toks, i, ownRequestClasses); isMethod {
				if fnName == "constructor" {
					for _, p := range params {
						if p.isProp {
							recordField(cur.cls, p.name, p.className, p.line, false)
						}
					}
				}
				pendingParams = params
				pendingFunc = true
				pendingFuncName = fnName
				i = afterParen - 1
				continue
			}
			if field, valCls, uninit, nextIdx, ok := jsTryClassField(toks, i, cur, ownRequestClasses); ok {
				recordField(cur.cls, field, valCls, t.line, uninit)
				i = nextIdx - 1
				continue
			}
		}

		// `this.field = expr` assignment inside a class.
		if t.kind == jsTokIdent && t.text == "this" && (i == 0 || toks[i-1].text != ".") {
			if cls := cur.enclosingClass(); cls != nil && i+3 < n &&
				toks[i+1].kind == jsTokPunct && toks[i+1].text == "." &&
				toks[i+2].kind == jsTokIdent &&
				toks[i+3].kind == jsTokPunct && toks[i+3].text == "=" {
				field := toks[i+2].text
				valCls, nextIdx := jsEvalRHSClass(toks, i+4, cur, ownRequestClasses)
				recordField(cls, field, valCls, t.line, false)
				i = nextIdx - 1
				continue
			}
		}

		// Plain reassignment `ident = expr` (not member access `obj.ident =`, not object key).
		if t.kind == jsTokIdent && i+1 < n && toks[i+1].kind == jsTokPunct && toks[i+1].text == "=" {
			if i > 0 && toks[i-1].kind == jsTokPunct && (toks[i-1].text == "." || toks[i-1].text == "?.") {
				continue
			}
			if b := cur.lookupVar(t.text); b != nil {
				valCls, nextIdx := jsEvalRHSClass(toks, i+2, cur, ownRequestClasses)
				b.assign(valCls)
				i = nextIdx - 1
				continue
			}
			if parenDepth == 0 {
				valCls, nextIdx := jsEvalRHSClass(toks, i+2, cur, ownRequestClasses)
				bindVar(cur.enclosingFuncOrModule(), t.text, valCls, t.line, false, true, false)
				i = nextIdx - 1
				continue
			}
		}
	}

	// Close any unclosed scopes defensively.
	for cur != root {
		cur.toLine = lastLine
		cur = cur.parent
	}
	return root
}

// jsResolveOwnRequest returns the owning class name for `<recv>.request(...)`
// at stLine inside a unit with headerLine/funcName, or "" if recv is not
// provably an instance of an unambiguous same-file class with a `request` method.
func jsResolveOwnRequest(root *jsScope, ownRequestClasses map[string]string, unitHeaderLine int, unitFuncName string, stLine int, recv string) string {
	scope := jsScopeAt(root, unitHeaderLine, unitFuncName, stLine)

	// 1) `this.request(...)` inside a class with its own `request` method.
	if recv == "this" {
		if cls := scope.enclosingClass(); cls != nil {
			return ownRequestClasses[cls.name]
		}
		return ""
	}

	// 2) `this.<field>.request(...)` inside a class whose field holds an own class.
	if field, ok := strings.CutPrefix(recv, "this."); ok && !strings.Contains(field, ".") {
		if cls := scope.enclosingClass(); cls != nil {
			if b := cls.fields[field]; b != nil && !b.invalid && b.className != "" {
				return ownRequestClasses[b.className]
			}
		}
		return ""
	}

	// Only bare single-identifier receivers beyond `this.<field>`.
	if strings.Contains(recv, ".") {
		return ""
	}

	// 3) Scoped variable lookup (innermost scope first).
	for p := scope; p != nil; p = p.parent {
		b, ok := p.vars[recv]
		if !ok {
			continue
		}
		if !p.isModule && !b.isVar && b.declLine > stLine {
			continue
		}
		if !b.invalid && b.className != "" {
			return ownRequestClasses[b.className]
		}
		// Shadowed or invalidated by a non-own-class binding in scope.
		return ""
	}

	// 4) Direct class name (`new Client().request(...)` -> `Client.request`, or
	//    static `Client.request(...)`), when not shadowed by a variable.
	return ownRequestClasses[recv]
}

// jsScopeAt finds the innermost scope containing stLine.
func jsScopeAt(root *jsScope, unitHeaderLine int, unitFuncName string, stLine int) *jsScope {
	cur := root
	for len(cur.children) > 0 {
		// Binary search for the first child with fromLine > stLine.
		idx := sort.Search(len(cur.children), func(i int) bool {
			return cur.children[i].fromLine > stLine
		})
		var next *jsScope
		// Check candidates starting at or before stLine (at most a handful on the same line).
		for k := idx - 1; k >= 0; k-- {
			ch := cur.children[k]
			if ch.toLine < stLine {
				break
			}
			// If a one-line named function sits on stLine, enter it only when we are
			// actually inside that function (not an enclosing statement on the same
			// line). Anonymous arrow scopes on stLine apply to statements on stLine.
			if ch.isFunc && ch.funcName != "" && ch.fromLine == stLine && ch.toLine == stLine {
				if unitHeaderLine != stLine {
					continue
				}
				if unitFuncName != "" && ch.funcName != unitFuncName {
					continue
				}
			}
			next = ch
			break
		}
		if next == nil {
			break
		}
		cur = next
	}
	return cur
}

// jsEvalRHSClass checks whether the expression starting at toks[i] is an
// unchained `new OwnClass(...)` (or an alias of a valid `const` own-class
// variable), returning its class name (or "") and the index to resume scanning.
func jsEvalRHSClass(toks []jsTok, i int, cur *jsScope, ownRequestClasses map[string]string) (string, int) {
	n := len(toks)
	if i >= n {
		return "", i
	}
	// `new Client(...)` or `new Client<T>(...)` or `new Client` (unchained).
	if toks[i].kind == jsTokIdent && toks[i].text == "new" && i+1 < n && toks[i+1].kind == jsTokIdent {
		cls := toks[i+1].text
		j := i + 2
		// Reject qualified constructors like `new pg.Client(...)`.
		if j < n && toks[j].kind == jsTokPunct && toks[j].text == "." {
			return "", i
		}
		if j < n && toks[j].kind == jsTokPunct && toks[j].text == "<" {
			j = jsSkipAngles(toks, j)
		}
		if j < n && toks[j].kind == jsTokPunct && toks[j].text == "(" {
			j = jsSkipBalanced(toks, j, "(", ")")
		}
		// Reject chained calls or member reads like `new Client().getHttp()`.
		if j < n && toks[j].kind == jsTokPunct && (toks[j].text == "." || toks[j].text == "?." || toks[j].text == "[") {
			return "", i
		}
		if ownRequestClasses[cls] != "" {
			return cls, j
		}
		return "", i
	}

	// Simple alias of a valid `const` variable already bound to an own class:
	// `const alias = client;`
	if toks[i].kind == jsTokIdent && jsExprEndsAfter(toks, i+1) {
		if b := cur.lookupVar(toks[i].text); b != nil && b.isConst && !b.invalid && b.className != "" {
			return b.className, i + 1
		}
	}
	return "", i
}

func jsExprEndsAfter(toks []jsTok, i int) bool {
	if i >= len(toks) {
		return true
	}
	t := toks[i]
	if t.newLine {
		return true
	}
	if t.kind == jsTokPunct {
		switch t.text {
		case ";", ",", ")", "}", "]":
			return true
		}
	}
	return false
}

// jsParseVarDecl parses one `const`/`let`/`var` declaration statement starting
// right after the keyword, invoking emit for each bound variable.
func jsParseVarDecl(toks []jsTok, i int, cur *jsScope, ownRequestClasses map[string]string, emit func(name, cls string, line int, uninit bool)) int {
	n := len(toks)
	for i < n {
		t := toks[i]
		// Destructuring pattern: `{ a, b: c }` or `[a, b]` -> shadow every bound name.
		switch {
		case t.kind == jsTokPunct && (t.text == "{" || t.text == "["):
			closer := "}"
			if t.text == "[" {
				closer = "]"
			}
			end := jsSkipBalanced(toks, i, t.text, closer)
			jsCollectDestructuredIdents(toks[i+1:max(i+1, end-1)], func(name string, line int) {
				emit(name, "", line, false)
			})
			i = end
		case t.kind == jsTokIdent:
			name := t.text
			line := t.line
			i++
			// Optional TS definite assignment `!`.
			if i < n && toks[i].kind == jsTokPunct && toks[i].text == "!" {
				i++
			}
			// Optional TS type annotation `: Client`.
			typeCls := ""
			if i < n && toks[i].kind == jsTokPunct && toks[i].text == ":" {
				typeCls, i = jsParseSimpleTypeAnnotation(toks, i+1, ownRequestClasses)
			}
			switch {
			case i < n && toks[i].kind == jsTokPunct && toks[i].text == "=":
				i++
				// Class expression `const Client = class { ... }` defines the class
				// itself, not a shadowing variable.
				if i < n && toks[i].kind == jsTokIdent && (toks[i].text == "class" ||
					(toks[i].text == "abstract" && i+1 < n && toks[i+1].text == "class")) {
					return i
				}
				valCls, next := jsEvalRHSClass(toks, i, cur, ownRequestClasses)
				switch {
				case valCls != "":
					emit(name, valCls, line, false)
					i = next
				case typeCls != "":
					// Explicit TS type annotation `: Client` (e.g. `const c: Client = makeClient()`).
					emit(name, typeCls, line, false)
				default:
					emit(name, "", line, false)
				}
			case typeCls != "":
				emit(name, typeCls, line, false)
			default:
				// `let client;` with no initializer or type annotation.
				emit(name, "", line, true)
			}
		default:
			return i
		}

		// Advance past any remaining initializer tokens up to `,`, `;`, `in`, `of`,
		// `)`, `}`, or a newline outside brackets — stopping immediately before any
		// nested function, arrow, class, or block so the main scope walker visits it.
		depth := 0
		stop := false
		for i < n {
			tk := toks[i]
			if depth == 0 && tk.newLine && (i == 0 || toks[i-1].text != "," && toks[i-1].text != "=") {
				stop = true
				break
			}
			if tk.kind == jsTokIdent && (tk.text == "function" || tk.text == "class") {
				stop = true
				break
			}
			if tk.kind == jsTokPunct {
				switch tk.text {
				case "=>", "{":
					stop = true
				case "(", "[":
					depth++
				case ")", "]", "}":
					if depth == 0 {
						stop = true
					} else {
						depth--
					}
				case ";":
					if depth == 0 {
						i++
						stop = true
					}
				case ",":
					if depth == 0 {
						i++
						goto nextDeclarator
					}
				}
				if stop {
					break
				}
			} else if depth == 0 && tk.kind == jsTokIdent && (tk.text == "in" || tk.text == "of") {
				stop = true
				break
			}
			i++
		}
		if stop {
			break
		}
	nextDeclarator:
	}
	return i
}

// jsParseSimpleTypeAnnotation reads a TypeScript type annotation after `:` up
// to `=`, `,`, `;`, `)`, `{`, or newline. Returns the class name only when the
// annotation is an exact bare type in ownRequestClasses (optional `<...>`),
// rejecting unions (`Client | HttpClient`), intersections, arrays, or qualified types.
func jsParseSimpleTypeAnnotation(toks []jsTok, i int, ownRequestClasses map[string]string) (string, int) {
	n := len(toks)
	start := i
	cand := ""
	if i < n && toks[i].kind == jsTokIdent && ownRequestClasses[toks[i].text] != "" {
		cand = toks[i].text
		j := i + 1
		if j < n && toks[j].kind == jsTokPunct && toks[j].text == "<" {
			j = jsSkipAngles(toks, j)
		}
		if j >= n || toks[j].newLine || (toks[j].kind == jsTokPunct && (toks[j].text == "=" || toks[j].text == ";" || toks[j].text == "," || toks[j].text == ")" || toks[j].text == "{")) {
			return cand, j
		}
	}
	// Skip complex type annotation tokens up to the next delimiter at depth 0.
	depth := 0
	for k := start; k < n; k++ {
		tk := toks[k]
		if depth == 0 && tk.newLine {
			return "", k
		}
		if tk.kind == jsTokPunct {
			switch tk.text {
			case "(", "[", "{", "<":
				depth++
			case ")", "]", "}", ">":
				if depth == 0 {
					return "", k
				}
				depth--
			case "=", ";", ",":
				if depth == 0 {
					return "", k
				}
			}
		}
	}
	return "", n
}

// jsCollectDestructuredIdents emits every variable name bound by a JS
// destructuring pattern (`{ a, b: c, ...rest }` or `[x, y]`).
func jsCollectDestructuredIdents(toks []jsTok, emit func(name string, line int)) {
	n := len(toks)
	i := 0
	for i < n {
		t := toks[i]
		if t.kind == jsTokPunct && (t.text == "{" || t.text == "[") {
			closer := "}"
			if t.text == "[" {
				closer = "]"
			}
			end := jsSkipBalanced(toks, i, t.text, closer)
			jsCollectDestructuredIdents(toks[i+1:max(i+1, end-1)], emit)
			i = end
			continue
		}
		if t.kind == jsTokIdent {
			// In `{ key: alias }`, `key` is the property name, not a bound variable.
			if i+1 < n && toks[i+1].kind == jsTokPunct && toks[i+1].text == ":" {
				i += 2
				continue
			}
			emit(t.text, t.line)
			i++
			// Skip default value `= expr` up to `,` at depth 0.
			if i < n && toks[i].kind == jsTokPunct && toks[i].text == "=" {
				depth := 0
				for i < n {
					if toks[i].kind == jsTokPunct {
						switch toks[i].text {
						case "(", "[", "{":
							depth++
						case ")", "]", "}":
							depth--
						case ",":
							if depth == 0 {
								i++
								goto nextPart
							}
						}
					}
					i++
				}
			}
		nextPart:
			continue
		}
		i++
	}
}

// jsBindImportNames emits every local identifier introduced by an ESM `import`.
func jsBindImportNames(toks []jsTok, i int, emit func(name string, line int)) int {
	n := len(toks)
	j := i + 1
	for j < n {
		t := toks[j]
		if t.kind == jsTokPunct && t.text == ";" {
			return j + 1
		}
		if t.kind == jsTokIdent && t.text == "from" {
			// Skip past module specifier to end of import statement.
			for j < n && !(toks[j].kind == jsTokPunct && toks[j].text == ";") && !(j > i+1 && toks[j].newLine) {
				j++
			}
			if j < n && toks[j].text == ";" {
				j++
			}
			return j
		}
		if t.kind == jsTokIdent && t.text == "type" && j == i+1 {
			j++
			continue
		}
		if t.kind == jsTokIdent {
			if t.text == "as" && j+1 < n && toks[j+1].kind == jsTokIdent {
				emit(toks[j+1].text, toks[j+1].line)
				j += 2
				continue
			}
			// If followed by `as`, the original name is not bound locally.
			if j+1 < n && toks[j+1].kind == jsTokIdent && toks[j+1].text == "as" {
				j++
				continue
			}
			emit(t.text, t.line)
		}
		j++
	}
	return j
}

// jsParseParamSlice parses a function/method/arrow parameter list.
func jsParseParamSlice(toks []jsTok, ownRequestClasses map[string]string) []jsPendingParam {
	var out []jsPendingParam
	n := len(toks)
	i := 0
	for i < n {
		// Skip leading parameter modifiers (`public`, `private`, `protected`, `readonly`) and `...`.
		isProp := false
		for i < n {
			if toks[i].kind == jsTokPunct && toks[i].text == "." {
				i++
				continue
			}
			if toks[i].kind == jsTokIdent && jsParamModifier(toks[i].text) && i+1 < n && toks[i+1].kind == jsTokIdent {
				isProp = true
				i++
				continue
			}
			break
		}
		if i >= n {
			break
		}
		t := toks[i]
		if t.kind == jsTokPunct && (t.text == "{" || t.text == "[") {
			closer := "}"
			if t.text == "[" {
				closer = "]"
			}
			end := jsSkipBalanced(toks, i, t.text, closer)
			jsCollectDestructuredIdents(toks[i+1:max(i+1, end-1)], func(name string, line int) {
				out = append(out, jsPendingParam{name: name, line: line})
			})
			i = end
		} else if t.kind == jsTokIdent {
			name := t.text
			line := t.line
			i++
			if i < n && toks[i].kind == jsTokPunct && toks[i].text == "?" {
				i++
			}
			cls := ""
			if i < n && toks[i].kind == jsTokPunct && toks[i].text == ":" {
				cls, i = jsParseSimpleTypeAnnotation(toks, i+1, ownRequestClasses)
			}
			out = append(out, jsPendingParam{name: name, className: cls, line: line, isProp: isProp})
		}
		// Advance to next top-level `,`.
		depth := 0
		for i < n {
			if toks[i].kind == jsTokPunct {
				switch toks[i].text {
				case "(", "[", "{", "<":
					depth++
				case ")", "]", "}", ">":
					if depth > 0 {
						depth--
					}
				case ",":
					if depth == 0 {
						i++
						goto nextParam
					}
				}
			}
			i++
		}
	nextParam:
	}
	return out
}

func jsParamModifier(s string) bool {
	switch s {
	case "public", "private", "protected", "readonly", "override":
		return true
	}
	return false
}

// jsArrowParamsBefore extracts the parameters immediately preceding `=>` at toks[arrowIdx].
func jsArrowParamsBefore(toks []jsTok, arrowIdx int, ownRequestClasses map[string]string) []jsPendingParam {
	k := arrowIdx - 1
	// Skip optional TypeScript return type `): ReturnType =>`.
	if k >= 0 && toks[k].text != ")" {
		// Scan back to a `)` before a `:` at the same line/depth, if any.
		depth := 0
		for j := k; j >= 0; j-- {
			if toks[j].kind == jsTokPunct {
				switch toks[j].text {
				case ")", "]", "}", ">":
					depth++
				case "(", "[", "{", "<":
					if depth == 0 {
						goto noReturnType
					}
					depth--
				case ":":
					if depth == 0 && j > 0 && toks[j-1].kind == jsTokPunct && toks[j-1].text == ")" {
						k = j - 1
						goto foundParen
					}
				case ";", "=":
					if depth == 0 {
						goto noReturnType
					}
				}
			}
		}
	}
noReturnType:
	if k >= 0 && toks[k].kind == jsTokIdent {
		return []jsPendingParam{{name: toks[k].text, line: toks[k].line}}
	}
foundParen:
	if k >= 0 && toks[k].kind == jsTokPunct && toks[k].text == ")" {
		depth := 0
		for j := k; j >= 0; j-- {
			if toks[j].kind == jsTokPunct {
				switch toks[j].text {
				case ")":
					depth++
				case "(":
					depth--
					if depth == 0 {
						return jsParseParamSlice(toks[j+1:k], ownRequestClasses)
					}
				}
			}
		}
	}
	return nil
}

// jsArrowExprEnd finds the last token index of a brace-less arrow expression.
func jsArrowExprEnd(toks []jsTok, start int) int {
	depth := 0
	for k := start; k < len(toks); k++ {
		if toks[k].kind == jsTokPunct {
			switch toks[k].text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return max(start, k-1)
				}
				depth--
			case ",", ";":
				if depth == 0 {
					return max(start, k-1)
				}
			}
		}
	}
	return len(toks) - 1
}

// jsTryClassMethod checks if toks[i:] starts a class method definition
// `[modifiers...] name[<...>](params)[: ReturnType] {`.
func jsTryClassMethod(toks []jsTok, i int, ownRequestClasses map[string]string) ([]jsPendingParam, string, int, bool) {
	n := len(toks)
	j := i
	for j < n && toks[j].kind == jsTokIdent && jsMethodModifier(toks[j].text) {
		if j+1 < n && (toks[j+1].kind == jsTokIdent || (toks[j+1].kind == jsTokPunct && toks[j+1].text == "*")) {
			j++
			continue
		}
		break
	}
	if j < n && toks[j].kind == jsTokPunct && toks[j].text == "*" {
		j++
	}
	if j >= n || toks[j].kind != jsTokIdent {
		return nil, "", i, false
	}
	fnName := toks[j].text
	j++
	if j < n && toks[j].kind == jsTokPunct && toks[j].text == "<" {
		j = jsSkipAngles(toks, j)
	}
	if j >= n || toks[j].kind != jsTokPunct || toks[j].text != "(" {
		return nil, "", i, false
	}
	endP := jsSkipBalanced(toks, j, "(", ")")
	k := endP
	// Optional TypeScript return type `: ReturnType` before `{`.
	if k < n && toks[k].kind == jsTokPunct && toks[k].text == ":" {
		k = jsSkipReturnTypeBeforeBrace(toks, k+1)
	}
	if k >= n || toks[k].kind != jsTokPunct || toks[k].text != "{" {
		return nil, "", i, false
	}
	params := jsParseParamSlice(toks[j+1:max(j+1, endP-1)], ownRequestClasses)
	return params, fnName, k, true
}

// jsSkipReturnTypeBeforeBrace advances past a TypeScript method return type
// annotation up to the method body's opening `{`.
func jsSkipReturnTypeBeforeBrace(toks []jsTok, i int) int {
	n := len(toks)
	depth := 0
	for k := i; k < n; k++ {
		tk := toks[k]
		if tk.kind == jsTokPunct {
			switch tk.text {
			case "(", "[", "<":
				depth++
			case ")", "]", ">":
				if depth > 0 {
					depth--
				}
			case "{":
				if depth == 0 {
					// A `{` directly after `:`, `|`, `&`, or `=>` is an inline object
					// type literal (`: { ok: boolean } {`); otherwise it opens the body.
					if k > 0 && toks[k-1].kind == jsTokPunct && (toks[k-1].text == ":" || toks[k-1].text == "|" || toks[k-1].text == "&" || toks[k-1].text == "=>") {
						depth++
						continue
					}
					return k
				}
				depth++
			case "}":
				if depth > 0 {
					depth--
				}
			case ";":
				if depth == 0 {
					return k
				}
			}
		}
	}
	return n
}

func jsMethodModifier(s string) bool {
	switch s {
	case "public", "private", "protected", "static", "async", "override", "get", "set", "abstract", "readonly":
		return true
	}
	return false
}

// jsTryClassField checks if toks[i:] starts a class field declaration
// `[modifiers...] fieldName[?!][: Type][= init]`.
func jsTryClassField(toks []jsTok, i int, cur *jsScope, ownRequestClasses map[string]string) (field, valCls string, uninit bool, nextIdx int, ok bool) {
	n := len(toks)
	j := i
	for j < n && toks[j].kind == jsTokIdent && jsParamModifier(toks[j].text) {
		if j+1 < n && toks[j+1].kind == jsTokIdent {
			j++
			continue
		}
		break
	}
	if j >= n || toks[j].kind != jsTokIdent {
		return "", "", false, i, false
	}
	field = toks[j].text
	j++
	if j < n && toks[j].kind == jsTokPunct && (toks[j].text == "?" || toks[j].text == "!") {
		j++
	}
	typeCls := ""
	hasType := false
	if j < n && toks[j].kind == jsTokPunct && toks[j].text == ":" {
		hasType = true
		typeCls, j = jsParseSimpleTypeAnnotation(toks, j+1, ownRequestClasses)
	}
	if j < n && toks[j].kind == jsTokPunct && toks[j].text == "=" {
		// Arrow function field `request = (...) => {` is a method, not a client field.
		if j+1 < n {
			valCls, next := jsEvalRHSClass(toks, j+1, cur, ownRequestClasses)
			if valCls != "" {
				return field, valCls, false, next, true
			}
			if typeCls != "" {
				return field, typeCls, false, j + 1, true
			}
			return field, "", false, j + 1, true
		}
	}
	if hasType {
		return field, typeCls, false, j, true
	}
	if j < n && toks[j].kind == jsTokPunct && toks[j].text == ";" {
		return field, "", true, j + 1, true
	}
	return "", "", false, i, false
}
