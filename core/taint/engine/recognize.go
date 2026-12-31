package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/taint"
)

// langKind selects the small syntactic differences between the two supported
// languages (assignment keywords, call-chain punctuation). Everything else in
// recognition is shared.
type langKind int

const (
	langPython langKind = iota
	langJavaScript
	langPHP
	langJava
	langRuby
	langRust
	langCSharp
	langCPP
	langPerl
	langScala
	langKotlin
	langShell
	langPowerShell
	langSwift
	langLua
	langClojure
	langElixir
	langDart
	langGroovy
)

// recognizeStatement turns one logical line into a stmtDraft, or reports ok=false
// when the line is not one of the two shapes we model (an assignment or a
// call-bearing statement). It never panics on malformed input — unrecognized
// syntax simply yields no statement, which is the safe degrade (a missed flow,
// never a crash or a spurious finding).
func recognizeStatement(lang langKind, ll logicalLine) (st stmtDraft, ok bool) {
	return recognizeStatementWith(lang, ll, nil)
}

// recognizeStatementWith is recognizeStatement with an optional hook that may
// rewrite the statement's call chains before they are recorded. A language
// whose sink depends on state the chain text alone does not carry (the program
// a Rust Command builder was started with) classifies the call there.
func recognizeStatementWith(lang langKind, ll logicalLine, rewrite func(lhs string, calls []callChain) []callChain) (st stmtDraft, ok bool) {
	code := ll.code
	st.line = ll.line
	st.sinkArgs = map[string]sinkArgDraft{}

	lhs, rhs := splitAssignment(lang, code)
	if lhs != "" {
		st.assigns = lhs
		st.textless = textlessBinding(lang, code)
	}
	exprCode := code
	// rawExpr is the raw (un-blanked) text aligned to exprCode by byte offset,
	// so argument counting can tell a string-literal argument (blanked to spaces
	// in the code view) from an absent argument.
	rawExpr := ll.raw
	if lhs != "" {
		// Align both views to the RHS by trimming the same prefix length. The
		// code and raw strings share offsets, so cut raw at the code's rhs start.
		if idx := strings.Index(code, rhs); idx >= 0 && idx+len(rhs) <= len(rawExpr) {
			rawExpr = ll.raw[idx : idx+len(rhs)]
		}
		exprCode = rhs
	}

	// Extract every call chain and its argument text from the expression side.
	calls := extractCalls(lang, exprCode, rawExpr)
	if rewrite != nil {
		calls = rewrite(lhs, calls)
	}
	// A store into a property is a sink when the property is one:
	// `el.innerHTML = q`, `resp.StatusDescription = msg`. It is recorded as a
	// call of the property with the right-hand side as its argument, so the
	// catalog decides, exactly as for a call; a property no sink names is a
	// call nothing matches.
	if target, value, valueRaw, ok := propertyStore(code, ll.raw); ok {
		calls = append(calls, callChain{callee: target, codeArgs: value, rawArgs: valueRaw})
	}
	for i := range calls {
		st.calls = append(st.calls, calls[i].callee)
	}

	// Reads = variable names referenced in the expression (identifiers that are
	// not immediately followed by a call paren, i.e. not the callee itself, plus
	// bare identifiers). We union all argument reads and free identifier reads.
	reads := map[string]struct{}{}
	for _, id := range freeIdentifiers(lang, exprCode) {
		reads[id] = struct{}{}
	}
	for i := range calls {
		info := argInfo(lang, calls[i])
		for _, v := range info.taintedArgVars {
			reads[v] = struct{}{}
		}
		before, there := st.sinkArgs[calls[i].callee]
		st.sinkArgs[calls[i].callee] = info.after(before, there)
	}
	for r := range reads {
		st.reads = append(st.reads, r)
	}
	sortStrings(st.reads)

	st.chains = dottedChains(exprCode)

	// A mutator call on a container is a store into it (see containerMutators),
	// and so is Python's augmented assignment: `sql += user` keeps what sql
	// held and adds what user holds, exactly like `sql = sql + user`.
	// splitAssignment declines compound operators, so before this `x += y`
	// was no assignment at all and the taint it carried was dropped --
	// `body += f"<p>{q}</p>"; return body` and `sql += q; cursor.execute(sql)`
	// both went unreported.
	if st.assigns == "" {
		root, ok := containerMutationRoot(lang, code)
		if !ok {
			root, ok = augmentedAssignRoot(lang, code)
		}
		if ok {
			st.assigns = root
			if _, seen := reads[root]; !seen {
				st.reads = append(st.reads, root)
				sortStrings(st.reads)
			}
		}
	}

	if st.assigns == "" && len(st.calls) == 0 && len(st.reads) == 0 {
		return stmtDraft{}, false
	}
	st.value = exprCode
	if st.assigns != "" {
		st.expr = exprCode
		st.fixedHost = fixedHostRe.MatchString(ll.raw)
		// Read from the whole line, not the aligned RHS: the RHS is the TRIMMED
		// code view, and a literal is blank there, so a leading or trailing
		// literal -- the "SELECT ..." of `q = "SELECT ..." + id` -- is trimmed
		// off before the raw text is cut to it. A simple assignment's target
		// holds no literal, so the line's literals are the expression's.
		st.sqlVars = sqlBuiltVars(code, ll.raw)
	}
	return st, true
}

// splitAssignment splits an assignment into (lhs var, rhs expr). It recognizes a
// single top-level `=` (not `==`, `!=`, `<=`, `>=`, `:=`, or augmented ops like
// `+=`), outside any bracket, and requires a bare identifier LHS (dotted or
// subscripted targets are treated as non-assignments — their taint tracking
// needs field/element sensitivity we do not claim). Returns ("","") when the
// line is not a simple assignment.
func splitAssignment(lang langKind, code string) (lhs, rhs string) {
	depth := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if depth != 0 {
				continue
			}
			// Skip comparison/compound operators.
			if i+1 < len(code) && code[i+1] == '=' {
				i++
				continue
			}
			if i > 0 {
				switch code[i-1] {
				case '=', '!', '<', '>', ':', '+', '-', '*', '/', '%', '&', '|', '^':
					continue
				}
			}
			left := strings.TrimSpace(code[:i])
			right := strings.TrimSpace(code[i+1:])
			// JS declaration keywords, then a TypeScript annotation on the
			// binding (`const id: string = ...`).
			if lang == langJavaScript {
				left = stripLocalAnnotation(stripDeclKeyword(left), jsAnnotationKeywords)
			}
			// A Python annotated assignment (`uid: str = ...`, PEP 526).
			if lang == langPython {
				left = stripLocalAnnotation(left, pythonAnnotationKeywords)
			}
			// Java variable declarations put a type before the name
			// (`String user = ...`, `final int n = ...`, `Map<String,String> m = ...`).
			// Strip the leading type/modifiers so the bare declared name is the LHS.
			if lang == langJava {
				left = stripJavaDeclType(left)
			}
			// Rust `let` / `let mut` binding keywords, plus a trailing `: Type`
			// annotation on the binding (`let x: String = ...`).
			if lang == langRust {
				left = stripRustLetKeyword(left)
			}
			// C# declarations put a type (or `var`) before the name.
			if lang == langCSharp {
				left = stripCSharpDeclType(left)
			}
			// C/C++ declarations put a type before the name, possibly with
			// pointer/reference sigils (`char *user`, `const std::string& s`) or
			// `auto`. Strip the type so the bare declared name is the LHS.
			if lang == langCPP {
				left = stripCPPDeclType(left)
			}
			// Perl `my` / `our` / `local` binding keywords precede the name (the `$`
			// sigil is already stripped by normalization, leaving `my  x`). A list
			// assignment `my ($a, $b) = @_` is not a simple-ident LHS and is left to
			// fail isSimpleIdent below (we do not track list-destructuring taint).
			if lang == langPerl {
				left = stripPerlDeclKeyword(left)
			}
			// Scala `val` / `var` binding keywords, plus a trailing `: Type`
			// annotation on the binding (`val x: String = ...`).
			if lang == langScala {
				left = stripScalaValKeyword(left)
			}
			// Kotlin `val`/`var` binding keywords, plus a trailing `: Type`
			// annotation on the binding (`val x: String = ...`).
			if lang == langKotlin {
				left = stripKotlinDeclType(left)
			}
			// Swift `let` / `var` binding keywords, plus a trailing `: Type`
			// annotation on the binding (`let x: String = ...`).
			if lang == langSwift {
				left = stripSwiftLetKeyword(left)
			}
			// Lua `local` binding keyword precedes the name (`local x = e`). A plain
			// reassignment (`x = e`, no keyword) is returned unchanged. A multiple
			// assignment `local a, b = f()` is not a simple-ident LHS and is left to
			// fail isSimpleIdent below (we do not track list-destructuring taint).
			if lang == langLua {
				left = stripLuaLocalKeyword(left)
			}
			// Dart declarations use a `var`/`final`/`const` keyword or a leading
			// type (`String x = ...`, `final String x = ...`). Strip them so the
			// bare declared name is the LHS.
			if lang == langDart {
				left = stripDartDeclType(left)
			}
			// Groovy declarations use `def name`, a bare typed `Type name`, or a
			// plain reassignment `name`. Strip the `def`/type so the bare declared
			// name is the LHS.
			if lang == langGroovy {
				left = stripGroovyDeclType(left)
			}
			// Ruby's shared-state sigils (`@ivar`, `@@cvar`, `$global`) are part
			// of the NAME, not the expression. Strip them so the binding target is
			// the bare name the read side already produces.
			if lang == langRuby {
				left = stripRubyStateSigil(left)
			}
			if isSimpleIdentIn(lang, left) {
				return left, right
			}
			// An assignment to a member FIELD (`task.arguments = [...]`) binds no
			// bare name, so the tainted value never associated with the object and
			// a later bare `task.launch()` carried nothing to match. Bind the
			// RECEIVER: taint on any field is treated as taint on the object.
			if receiverTaintLangs[lang] {
				if root, ok := dottedAssignRoot(left); ok {
					return root, right
				}
			}
			// An assignment to a container ELEMENT (`$args{cmd} = $ENV{CMD}`)
			// binds no bare name, so the taint was lost at the store and the
			// later read of the element looked clean. Bind the CONTAINER.
			if containerTaintLangs[lang] {
				if root, ok := containerAssignRoot(left); ok {
					return root, right
				}
			}
			return "", ""
		}
	}
	return "", ""
}

// stripLocalAnnotation cuts a type annotation from an assignment LHS: the text
// after the first colon outside brackets, when what precedes it names a binding.
// `uid: Optional[str]` and `id: Record<string, string>` become the bare name;
// `d["a:b"]` and `a[1:2]` keep their colons, which sit inside brackets. A
// keyword before the colon is a clause, not a name: Python's `else: x = y` and
// a JS `default: x = y` are returned unchanged, so they bind nothing rather
// than binding a variable named after the keyword.
func stripLocalAnnotation(left string, keywords map[string]bool) string {
	depth := 0
	for i := 0; i < len(left); i++ {
		switch left[i] {
		case '(', '[', '{', '<':
			depth++
		case ')', ']', '}', '>':
			depth--
		case ':':
			if depth != 0 {
				continue
			}
			name := strings.TrimSpace(left[:i])
			if name == "" || keywords[name] || strings.ContainsAny(name, " \t\"'") {
				return left
			}
			return name
		}
	}
	return left
}

// Keywords that precede a colon as a clause, not as an annotated name.
var (
	pythonAnnotationKeywords = map[string]bool{
		"else": true, "try": true, "finally": true, "lambda": true, "case": true,
		"if": true, "elif": true, "while": true, "for": true, "with": true,
		"except": true, "match": true, "class": true, "def": true,
	}
	jsAnnotationKeywords = map[string]bool{"default": true, "case": true}
)

// stripDeclKeyword removes a leading const/let/var from a JS assignment LHS.
func stripDeclKeyword(left string) string {
	for _, kw := range []string{"const ", "let ", "var "} {
		if strings.HasPrefix(left, kw) {
			return strings.TrimSpace(strings.TrimPrefix(left, kw))
		}
	}
	return left
}

// stripPerlDeclKeyword removes a leading `my` / `our` / `local` binding keyword
// from a Perl assignment LHS, leaving the bare declared name. After sigil
// normalization the LHS reads `my  cmd` (sigil blanked to a space), so the
// keyword and any surrounding whitespace are trimmed. A plain reassignment
// (`cmd = e`, no keyword) is returned unchanged.
func stripPerlDeclKeyword(left string) string {
	left = strings.TrimSpace(left)
	for _, kw := range []string{"my", "our", "local"} {
		if left == kw {
			return ""
		}
		if strings.HasPrefix(left, kw+" ") || strings.HasPrefix(left, kw+"\t") {
			return strings.TrimSpace(left[len(kw):])
		}
	}
	return left
}

// stripLuaLocalKeyword removes a leading `local ` binding keyword from a Lua
// assignment LHS, leaving the bare declared name. `local x = e` yields `x`; a
// plain reassignment `x = e` is returned unchanged.
func stripLuaLocalKeyword(left string) string {
	left = strings.TrimSpace(left)
	if left == "local" {
		return ""
	}
	if strings.HasPrefix(left, "local ") || strings.HasPrefix(left, "local\t") {
		return strings.TrimSpace(left[len("local"):])
	}
	return left
}

// stripRustLetKeyword removes a leading `let ` / `let mut ` binding keyword and
// any `: Type` annotation from a Rust assignment LHS, leaving the bare binding
// name. `let x = e`, `let mut x = e`, and `let x: String = e` all yield `x`.
// A non-`let` LHS (a reassignment `x = e`) is returned with only the annotation
// stripped, so `x: T = e` still resolves to `x` (rare, but harmless).
func stripRustLetKeyword(left string) string {
	left = strings.TrimSpace(left)
	if strings.HasPrefix(left, "let ") {
		left = strings.TrimSpace(strings.TrimPrefix(left, "let "))
		if strings.HasPrefix(left, "mut ") {
			left = strings.TrimSpace(strings.TrimPrefix(left, "mut "))
		}
	}
	// Drop a `: Type` annotation on the binding (`x: String` -> `x`).
	if i := strings.IndexByte(left, ':'); i >= 0 {
		left = strings.TrimSpace(left[:i])
	}
	return left
}

// stripCSharpDeclType reduces a C# assignment LHS to its bare variable name by
// dropping a leading type (or `var`) declaration. A C# local declaration reads
// `<type> name = expr` — e.g. `var name`, `string user`, `SqlCommand cmd`,
// `List<int> xs`, `byte[] data`, `IEnumerable<string> rows`. The variable name
// is the LAST whitespace-separated token; everything before it is the type
// (possibly with generic/array brackets, already balanced in the code view).
// A single bare token (`name`) is returned unchanged — it is a plain
// reassignment, not a declaration. Best-effort and deterministic: an
// unrecognizable LHS falls through to isSimpleIdent, which rejects it safely.
func stripCSharpDeclType(left string) string {
	left = strings.TrimSpace(left)
	// Find the last top-level space (not inside <...> or [...]) — the boundary
	// between the type and the variable name.
	depth := 0
	lastSpace := -1
	for i := 0; i < len(left); i++ {
		switch left[i] {
		case '<', '[', '(':
			depth++
		case '>', ']', ')':
			if depth > 0 {
				depth--
			}
		case ' ', '\t':
			if depth == 0 {
				lastSpace = i
			}
		}
	}
	if lastSpace < 0 {
		return left // bare identifier: a plain reassignment
	}
	return strings.TrimSpace(left[lastSpace+1:])
}

// callChain is a recognized call: its normalized callee key, the code-view
// argument text (literals blanked) used to find variable reads, and the raw
// argument text (literals intact) used to count positional arguments.
type callChain struct {
	callee   string
	codeArgs string
	rawArgs  string
	// alone says that what the call gives goes nowhere else in its statement, see standsAlone.
	alone bool
	// start and end are where the call stands, from topLevelCalls.
	start, end, argsStart int
}

// standsAlone reports a call that is an argument, an entry, a value that is set or returned, or
// the end of the statement. Behind any other one may stand what it gets: run(a).arg(v), run(a) << v.
func standsAlone(code string, start, end int) bool {
	before, behind := strings.TrimRight(code[:start], " \t\n"), strings.TrimLeft(code[end:], " \t\n;")
	if before != "" {
		if c := before[len(before)-1]; !isIdentPart(c) && !strings.ContainsRune("(,=[;", rune(c)) {
			return false
		}
	}
	return behind == "" || behind[0] == ','
}

// valueMethod stands before a method that is called on a value without a name, as in
// [a, b].join(c) and /x/.exec(a): it is no function that the file imports (#1626).
const valueMethod = "()."

// ofValue reports whether the name at start is such a method, and not one behind three dots.
func ofValue(code string, start int) bool {
	return start > 0 && code[start-1] == '.' && (start < 2 || code[start-2] != '.')
}

// calledIn is the name that a call in the code stands for.
func calledIn(lang, code string, c callChain) string {
	if (lang == "python" || lang == "javascript") && ofValue(code, c.start) {
		return valueMethod + c.callee
	}
	return c.callee
}

// extractCalls finds every `chain(args)` in code and returns the normalized
// callee plus both argument views. raw must be byte-aligned to code (same length
// and offsets) so argument slices line up. Nested calls are all reported.
func extractCalls(lang langKind, code, raw string) []callChain {
	var calls []callChain
	i := 0
	n := len(code)
	aligned := len(raw) == len(code)
	// A method called on a call's result -- `res.status(400).send(body)`,
	// `builder.where(x).execute()` -- continues the chain it was called on,
	// so its callee is `res.status.send`, not a bare `send` with no receiver.
	// Catalog lookups try every suffix, so what matched `send` still does.
	lastEnd, lastCallee := -1, ""
	for i < n {
		prefix := ""
		if code[i] == '.' && i == lastEnd && lastCallee != "" && i+1 < n && isIdentStart(code[i+1]) {
			prefix = lastCallee + "."
			i++
		} else if !isIdentStart(code[i]) {
			i++
			continue
		}
		start := i
		for i < n && (isIdentPart(code[i]) || code[i] == '.') {
			i++
		}
		chain := prefix + code[start:i]
		j := i
		for j < n && (code[j] == ' ' || code[j] == '\t') {
			j++
		}
		if j >= n || code[j] != '(' {
			continue // not a call, just an identifier/attribute read
		}
		codeArgs, end := balancedArgs(code, j)
		rawArgs := codeArgs
		if aligned && j < end-1 && end-1 <= len(raw) {
			// end indexes just past ')'; the args span is (j+1, end-1).
			rawArgs = raw[j+1 : end-1]
		}
		callee := normalizeCallee(chain)
		if prefix == "" && (lang == langPython || lang == langJavaScript) && ofValue(code, start) {
			callee = valueMethod + callee
		}
		alone := prefix == "" && standsAlone(code, start, end)
		if callee != "" {
			calls = append(calls, callChain{callee: callee, codeArgs: codeArgs, rawArgs: rawArgs, alone: alone})
		}
		// Recurse into the argument text so NESTED calls are also captured —
		// e.g. the inner shlex.quote in os.system(shlex.quote(user)). Both views
		// stay aligned (same span slice), so nested arg counting still works.
		if codeArgs != "" {
			nested := extractCalls(lang, codeArgs, rawArgs)
			for k := range nested {
				nested[k].alone = nested[k].alone && alone // as in wrap(run(a)).arg(v)
			}
			calls = append(calls, nested...)
		}
		i = end
		lastEnd, lastCallee = end, callee
	}
	return calls
}

// dottedChains returns every dotted identifier chain in code (a.b.c), whether
// or not it is called. Single bare identifiers are excluded (they are ordinary
// variable reads, already tracked); only multi-segment chains are returned,
// since those are what source ATTRIBUTES look like (request.args, req.query).
// Deterministic and deduplicated.
func dottedChains(code string) []string {
	seen := map[string]struct{}{}
	var out []string
	i := 0
	n := len(code)
	for i < n {
		if !isIdentStart(code[i]) {
			// Skip a leading '.' so we don't start mid-chain.
			i++
			continue
		}
		start := i
		for i < n && (isIdentPart(code[i]) || code[i] == '.') {
			i++
		}
		chain := code[start:i]
		if strings.Contains(chain, ".") {
			if _, dup := seen[chain]; !dup {
				seen[chain] = struct{}{}
				out = append(out, chain)
			}
		}
	}
	return out
}

// balancedArgs returns the text inside the parentheses starting at open (which
// must index a '(') and the index just past the matching ')'. Handles nested
// brackets. Literals are already blanked, so no in-string paren confusion.
func balancedArgs(code string, open int) (args string, end int) {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return code[open+1 : i], i + 1
			}
		}
	}
	return code[open+1:], len(code)
}

// normalizeCallee maps a raw dotted chain to the catalog's call key. It keeps
// the most specific suffix the catalog is likely to hold: the full chain, and —
// so that framework-prefixed chains match — progressively shorter dotted
// suffixes are what the catalog lookup will try (see suffixKeys). Here we return
// the trailing chain, dropping a leading receiver variable only when it is a
// bracket/subscript artifact. The catalog matching does suffix fallback.
func normalizeCallee(chain string) string {
	chain = strings.TrimSpace(chain)
	if chain == "" {
		return ""
	}
	// A pure builtin like eval/exec/open/input has no dot.
	return chain
}

// suffixKeys returns the dotted suffixes of a call chain from longest to
// shortest, e.g. "flask.request.args.get" → ["flask.request.args.get",
// "request.args.get", "args.get", "get"]. The engine tries each against the
// catalog in order, so a framework-prefixed chain (flask.request.args.get) and
// an aliased-import chain still match the catalog's canonical suffix
// (request.args.get) without the catalog enumerating every prefix. Longest-first
// keeps the match specific.
//
// A chain of n calls asks this for each of them, and every ending of every name is
// n³ bytes: 500 calls in 2.5 KB took a minute (#1525). No key of the catalog has
// more than taint.MaxCallNames names, so a longer ending cannot match and is left
// out. Nothing the catalog holds is missed. The keys share chain's text.
func suffixKeys(chain string) []string {
	var ends [taint.MaxCallNames]string
	n := len(ends)
	for end := len(chain); end >= 0 && n > 0; {
		end = strings.LastIndexByte(chain[:end], '.')
		n--
		ends[n] = chain[end+1:]
	}
	workcount.Add(workcount.NameLookup, len(ends[n]))
	return slices.Clone(ends[n:])
}

// sourceKeys returns the keys sourceForChain starts from, for each name of the chain
// that a source of lang begins with, in order: what stands from there on, up to as
// many names as a key of the catalog can have. It reads the whole chain, since a source may
// stand at its very beginning; only the keys are bounded.
func (e *StructuralEngine) sourceKeys(lang, chain string) []string {
	starts := e.cat.SourceStarts(lang)
	var out []string
	for at := 0; ; {
		first, _, more := strings.Cut(chain[at:], ".")
		if starts[first] {
			key := chain[at:]
			for i, names := 0, 0; i < len(key); i++ {
				if key[i] != '.' {
					continue
				}
				names++
				if names == taint.MaxCallNames {
					key = key[:i]
				}
			}
			out = append(out, key)
			workcount.Add(workcount.NameLookup, len(key))
		}
		if !more {
			return out
		}
		at += len(first) + 1
	}
}

var receiverTaintLangs = map[langKind]bool{
	// C#: ADO.NET builds a query in a property, `cmd.CommandText = sql;
	// cmd.ExecuteNonQuery();`, and DirectorySearcher's Filter the same way.
	langCSharp: true,
	langSwift:  true,
	langCPP:    true,
	langDart:   true,
}

func dottedAssignRoot(left string) (string, bool) {
	if left == "" || !strings.Contains(left, ".") {
		return "", false
	}
	segs := strings.Split(left, ".")
	for _, seg := range segs {
		if !isBareIdent(strings.TrimSpace(seg)) {
			return "", false
		}
	}
	root := strings.TrimSpace(segs[0])
	if isKeyword(root) {
		return "", false
	}
	return root, true
}

// containerTaintLangs are the languages where an assignment to a container
// ELEMENT is modeled as tainting the whole container. Like receiver taint this
// is field-INSENSITIVE — a taint on any element taints every read of the
// container — so it can only widen taint and is enabled per language as a
// corpus demands it.
var containerTaintLangs = map[langKind]bool{
	langPerl: true,
	langDart: true,
	// Python: `m['k'] = param; bar = m['k']` -- the OWASP Benchmark for
	// Python routes injection cases through element stores like this.
	langPython: true,
	// PHP: `$a['k'] = $_GET['x']` and the append form `$a[] = $x`. Arrays are
	// PHP's only container, so a store into one is how request data is
	// collected before a query is built from it.
	langPHP: true,
	// Java is NOT here: `arr[0] = param` reaches splitAssignment's Java
	// declaration-type stripping, which mangles the subscripted target, so an
	// array element store is still unmodelled. Java's collections and
	// builders are covered by containerMutators below.
}

// containerMutators are, per language, the methods that MUTATE their receiver
// container in place (`urls.add(x)`, `buf.write(x)`). A call to one is a store
// into the container with no `=` for splitAssignment to see, so before this the
// taint was lost at the store exactly as it was for `list[0] = x` before
// containerTaintLangs. The statement is modeled as a rebinding of the receiver
// that also READS it (`urls = urls.add(x)`): taint already in the container is
// kept, taint in the arguments is added. Container-level and field-insensitive,
// like containerTaintLangs, and enabled per language as a corpus demands it.
var containerMutators = map[langKind]map[string]bool{
	// Python's in-place mutators on lists, sets, dicts and deques, plus the
	// store-into-object calls the OWASP Benchmark for Python uses
	// (configparser's set) and file-like buffers (io.StringIO's write).
	langPython: {
		"append": true, "extend": true, "insert": true, "appendleft": true,
		"add": true, "update": true, "setdefault": true, "set": true,
		"write": true, "put": true,
	},
	langDart: {
		"add": true, "addAll": true, "insert": true, "insertAll": true,
		"addEntries": true, "write": true, "writeln": true, "writeAll": true,
	},
	// Java collections and builders: `map.put(k, param)`, `list.add(param)`,
	// `sb.append(param)`. PreparedStatement's setString/setInt are absent on
	// purpose: binding a value is the safe form, and must not taint the
	// statement.
	langJava: {
		"put": true, "putAll": true, "putIfAbsent": true, "add": true,
		"addAll": true, "addElement": true, "addFirst": true, "addLast": true,
		"offer": true, "push": true, "set": true, "append": true, "insert": true,
		"setProperty": true,
	},
}

// containerMutationRoot returns the receiver of a whole-statement mutator call
// (`urls.add(x)` -> `urls`). The statement must be exactly `IDENT.method(...)`
// with the call's parenthesis closing the statement, so a chained or nested
// call (`urls.add(x).length`, `f(urls.add(x))`) yields ok=false rather than a
// misattributed binding.
func containerMutationRoot(lang langKind, code string) (string, bool) {
	mutators := containerMutators[lang]
	if mutators == nil {
		return "", false
	}
	code = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(code), ";"))
	dot := strings.IndexByte(code, '.')
	open := strings.IndexByte(code, '(')
	if dot <= 0 || open < dot+2 {
		return "", false
	}
	root, method := code[:dot], code[dot+1:open]
	if !isBareIdent(root) || isKeyword(root) || !mutators[method] {
		return "", false
	}
	// A chain of mutators on the same receiver -- `sb.append(a).append(b)`,
	// the ordinary Java builder idiom -- is still a store into the root.
	for end := matchParen(code, open); end >= 0; {
		if end == len(code)-1 {
			return root, true
		}
		rest := code[end+1:]
		next := strings.IndexByte(rest, '(')
		if !strings.HasPrefix(rest, ".") || next < 2 || !mutators[rest[1:next]] {
			return "", false
		}
		end = matchParen(code, end+1+next)
	}
	return "", false
}

// containerAssignRoot returns the container name of an element-assignment target
// (`args{cmd}` -> `args`, `list[0]` -> `list`). The subscript must be a single
// balanced `{...}`/`[...]` that ends the target, so a nested or dotted target
// yields ok=false rather than a misattributed binding.
func containerAssignRoot(left string) (string, bool) {
	i := 0
	for i < len(left) && isIdentPart(left[i]) {
		i++
	}
	if i == 0 || i >= len(left) {
		return "", false
	}
	open := left[i]
	if open != '{' && open != '[' {
		return "", false
	}
	closing := byte('}')
	if open == '[' {
		closing = ']'
	}
	depth := 0
	for j := i; j < len(left); j++ {
		switch left[j] {
		case open:
			depth++
		case closing:
			depth--
			if depth == 0 {
				// The subscript must end the target.
				if j != len(left)-1 {
					return "", false
				}
				root := left[:i]
				if isKeyword(root) || !isBareIdent(root) {
					return "", false
				}
				return root, true
			}
		}
	}
	return "", false
}

// stripRubyStateSigil removes a leading `@@`, `@` or `$` from a Ruby assignment
// target so `@cmd` binds the name `cmd` — which is what freeIdentifiers already
// produces on the read side, so the two agree.
func stripRubyStateSigil(left string) string {
	switch {
	case strings.HasPrefix(left, "@@"):
		return left[2:]
	case strings.HasPrefix(left, "@"), strings.HasPrefix(left, "$"):
		return left[1:]
	}
	return left
}

// rubyStateSigilName returns the bare name of a Ruby shared-state assignment
// target (`@cmd = ...` -> `cmd`), or "" when the line does not assign one.
func rubyStateSigilName(code string) string {
	t := strings.TrimLeft(code, " \t")
	if t == "" || (t[0] != '@' && t[0] != '$') {
		return ""
	}
	lhs, _ := splitAssignment(langRuby, t)
	if lhs == "" || !isSimpleIdent(lhs) {
		return ""
	}
	return lhs
}

// pyAugmentedAssign matches `name op= expr` for Python's augmented operators.
var pyAugmentedAssign = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*(?:\*\*|//|<<|>>|[-+*/%@&|^])=[^=]`)

// cAugmentedAssign matches `target op= expr` for the C-family compound
// operators. The target is a name, a dotted field (`cmd.CommandText`) or one
// subscript (`parts[i]`); which of the last two bind anything depends on the
// language (receiverTaintLangs, containerTaintLangs).
var cAugmentedAssign = regexp.MustCompile(`^\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*|[A-Za-z_]\w*\s*\[[^\]]*\])\s*(?:<<|>>|\?\?|[-+*/%&|^])=[^=]`)

// cAugmentedLangs are the languages whose compound assignment `x += y` is
// matched by cAugmentedAssign. PHP's `.=` arrives as `+=` after its
// normalization; Go has its own AST extractor.
var cAugmentedLangs = map[langKind]bool{
	langJava: true, langJavaScript: true, langPHP: true, langCSharp: true,
	langCPP: true, langRust: true, langScala: true, langKotlin: true,
	langSwift: true, langDart: true, langGroovy: true, langRuby: true,
	langPowerShell: true,
}

// augmentedAssignRoot returns the variable a compound assignment updates:
// `sql += user` keeps what sql held and adds what user holds, exactly like
// `sql = sql + user`. Python has its own operator set; the C-family languages
// share one. Before the C-family case, `sql += param` in Java, C#, PHP or
// JavaScript assigned nothing and the taint it carried was dropped -- the
// ordinary way SQL and HTML are built in a loop.
func augmentedAssignRoot(lang langKind, code string) (string, bool) {
	if lang == langPython {
		if m := pyAugmentedAssign.FindStringSubmatch(code); m != nil {
			return m[1], true
		}
		return "", false
	}
	if !cAugmentedLangs[lang] {
		return "", false
	}
	m := cAugmentedAssign.FindStringSubmatch(code)
	if m == nil {
		return "", false
	}
	target := strings.Join(strings.Fields(m[1]), "")
	switch {
	case isSimpleIdent(target):
		return target, true
	case strings.Contains(target, "["):
		if containerTaintLangs[lang] {
			return containerAssignRoot(target)
		}
	case receiverTaintLangs[lang]:
		return dottedAssignRoot(target)
	}
	return "", false
}

// propertySinks are the properties a store into is a sink. A store is not a
// call: matching every property against the call sinks by name read
// `exports.fetch = fetch` in a polyfill as SSRF.
var propertySinks = map[string]bool{
	"innerHTML": true, "outerHTML": true, "srcdoc": true, // DOM
	"href":              true, // location.href; the catalog names the receiver
	"StatusDescription": true, // ASP.NET Response
}

// propertyStore splits `a.b.prop = value` (a top-level single `=`, the target
// a dotted chain ending in a property) into the target chain, with any call
// arguments in it dropped (`document.getElementById("x").innerHTML` ->
// "document.getElementById.innerHTML"), and the value in both views.
func propertyStore(code, raw string) (target, value, valueRaw string, ok bool) {
	eq := -1
	depth := 0
	for i := 0; i < len(code) && eq < 0; i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if depth != 0 {
				continue
			}
			if i+1 < len(code) && (code[i+1] == '=' || code[i+1] == '>') {
				return "", "", "", false
			}
			if i > 0 && strings.IndexByte("=!<>:+-*/%&|^?", code[i-1]) >= 0 {
				return "", "", "", false
			}
			eq = i
		}
	}
	if eq < 0 {
		return "", "", "", false
	}
	left := strings.TrimSpace(code[:eq])
	var chain strings.Builder
	for i := 0; i < len(left); i++ {
		c := left[i]
		switch {
		case c == '(':
			end := matchParen(left, i)
			if end < 0 {
				return "", "", "", false
			}
			i = end
		case isIdentPart(c) || c == '.':
			chain.WriteByte(c)
		case c == ' ' || c == '\t':
		default:
			return "", "", "", false
		}
	}
	target = strings.Trim(chain.String(), ".")
	dot := strings.LastIndexByte(target, '.')
	if dot <= 0 || !isIdentStart(target[dot+1]) || !propertySinks[target[dot+1:]] {
		return "", "", "", false
	}
	value = code[eq+1:]
	valueRaw = value
	if len(raw) == len(code) {
		valueRaw = raw[eq+1:]
	}
	return target, value, valueRaw, true
}
