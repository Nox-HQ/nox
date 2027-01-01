// Package engine turns source files into taint Units and runs a deterministic,
// intraprocedural, argument-aware taint analysis over them. It is the first real
// dataflow layer above the core/taint catalog foundation: where the catalog
// answers "is this call a source/sink/sanitizer", this package answers "does an
// untrusted value actually reach a dangerous call in this function".
//
// WHY a line/statement recognizer rather than a full parser: Nox ships a single
// static pure-Go binary with no CGo and no heavy parser dependency. A full
// Python/JS grammar (tree-sitter et al.) is CGo or a large pure-Go port — a cost
// the project deliberately refuses. Instead we lean on core/lexctx to see only
// real CODE (never strings/comments) and recognize the two statement shapes that
// carry the overwhelming majority of injection bugs: an assignment `lhs = expr`
// and a bare call `callee(args)`. This is intraprocedural and straight-line by
// construction; its limits are documented on StructuralEngine and are exactly
// the boundary where the cross-file taint-analysis plugin takes over.
package engine

import (
	"path/filepath"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// unitDraft is the extractor's internal, pre-catalog view of one analyzable
// scope (a function body or the module top level). It is converted to a
// taint.Unit at the analyzer boundary. Kept unexported so the extractor's shape
// stays an implementation detail of this package.
type unitDraft struct {
	funcName string
	// params are the positional parameter names of the function, in declaration
	// order. Empty for the module unit. Used by the interprocedural summary pass
	// to map a caller argument position to the callee parameter it binds.
	params []string
	// requestBound maps a parameter a web framework binds from the request by
	// annotation to its source sentinel (see annotated_params.go).
	requestBound map[string]string
	// formParams are the parameters declared as FormData: see serverActionParams.
	formParams []string
	// objectParams are the request-bound parameters declared as an object.
	objectParams map[string]bool
	// lines is the code of the body, for markTextless (Java, Kotlin, C#).
	lines []string
	// textless are the parameters declared with a type that holds no text.
	// It maps each to the type.
	textless map[string]string
	// headerLine is the line the function's header starts on.
	headerLine int
	// boundTypes are the types of C# parameters without their attributes.
	boundTypes map[string]string
	// connections: see taint.Unit.Connections.
	connections     map[string]bool
	stmts           []stmtDraft
	iterationScopes []taint.ScopeEvent
	folderGuards    []taint.HostAllowlist
	// guards are the function's branch conditions (see taint.Unit.Guards). Only
	// calls and reads are meaningful on them.
	guards []stmtDraft
}

// stmtDraft is one recognized simple statement: either an assignment or a bare
// call. It mirrors taint.Statement but stays internal so extraction can evolve
// without touching the foundation's contract.
type stmtDraft struct {
	line    int
	assigns string
	// conditional: see taint.Statement.Conditional.
	conditional bool
	calls       []string
	reads       []string
	// chains are the dotted attribute/identifier chains read on the RHS,
	// whether or not followed by a call (e.g. "request.args", "req.query"). They
	// let the engine recognize source ATTRIBUTES (request.args) alongside source
	// CALLS (request.args.get) — many web sources are attribute accesses, not
	// calls.
	chains   []string
	sinkArgs map[string]sinkArgDraft
	// expr is the code view (literals blanked) of the value a binding assigns,
	// or "" when the extractor has no expression text for it. The engine scans
	// it for a sanitizer WRAPPING the source, so `n = int(source())` binds n
	// with command/sql injection cleared instead of tainting it afresh.
	expr string
	// beside: see taint.Statement.Beside.
	beside []string
	text   string // see taint.Statement.Text
	value  string // the statement's expression: what a return returns
	// fixedHost: see taint.Statement.FixedHost.
	fixedHost bool
	// sqlVars: see taint.Statement.SQLVars.
	sqlVars []string
	// returns are the variable names returned by a `return x` / `return a, b`
	// statement. Empty for non-return statements. The interprocedural summary
	// pass uses it to decide whether a parameter reaches the function's return.
	returns []string
	// fieldBinding: see taint.Statement.FieldBinding.
	fieldBinding bool
	// opensObject: see taint.Statement.OpensObject.
	opensObject bool
	// adds: see taint.Statement.Adds.
	adds bool
	// isReturn marks a return statement; see taint.Statement.IsReturn.
	isReturn bool
	// returnsArgv: see taint.Statement.ReturnsArgv.
	returnsArgv bool
	// textless is the type the statement declares its target with, if it holds no
	// text (typed_values.go).
	textless string
}

// sinkArgDraft is the internal form of taint.SinkArgInfo (see there for the
// per-field semantics). It records the argument-shape evidence gathered at a
// sink call site so the engine can apply the catalog's argument notes.
type sinkArgDraft struct {
	taintedArgVars []string
	textless       map[string]bool // see taint.SinkArgInfo.Textless
	inHost         map[string]bool // see taint.SinkArgInfo.InHost
	afterMinus     map[string]bool // see taint.SinkArgInfo.AfterMinus
	// argsCode and argsRaw are the text of all arguments, without and with the
	// text of literals, for textless.
	argsCode, argsRaw string
	alone             bool // see callChain
	fixedNames        bool // see taint.SinkArgInfo.FixedNames
	plainArguments    bool // see taint.SinkArgInfo.PlainArguments
	besideArguments   []string
	// fixedServer and fixedServerNames: see taint.SinkArgInfo.FixedServer.
	fixedServer      []int
	fixedServerNames []string
	argCount         int
	shellTrue        bool
	firstArgTainted  bool
	// lead is what the first argument begins with (Go), first what it is; see
	// sql_slot.go.
	lead  string
	first taint.FirstArg
	// firstArgSQLVars: see taint.SinkArgInfo.FirstArgSQLVars.
	firstArgSQLVars []string
	// shellProgram records that the PROGRAM being executed is itself a shell —
	// `subprocess.run(["sh", "-c", cmd])`, `spawn("bash", ["-c", cmd])`. The
	// arg-vector exemption rests on the premise that no shell interprets the
	// arguments, and naming a shell as the program is exactly how that premise
	// fails.
	shellProgram bool
	// positionalVars lists, per positional argument slot, the variable names in
	// that slot (index 0 = first positional). Used by the interprocedural pass to
	// bind a caller argument position to a callee parameter index.
	positionalVars [][]string
	// positionalArgs lists, per positional argument slot (index-aligned with
	// positionalVars), the code-view text of that slot. It lets the engine spot a
	// SOURCE used directly as a sink argument (sink(source())), which binds no
	// variable and is otherwise invisible to variable propagation.
	positionalArgs []string
	argTexts       []string // see taint.SinkArgInfo.ArgTexts
	// earlier: see taint.SinkArgInfo.Earlier.
	earlier []sinkArgDraft
	// keywordArgs maps a keyword argument's name to the code-view text of its
	// value (`url="…"` -> blanks), and keywordVars to the variables in it. See
	// taint.SinkArgInfo.KeywordVars.
	keywordArgs map[string]string
	keywordVars map[string][]string
	// promptRoles maps a variable appearing inside a chat/LLM prompt argument to the
	// chat role of the message it lands in (see taint.SinkArgInfo.PromptRoles). Only
	// populated for Python chat-message-shaped calls; nil otherwise.
	promptRoles map[string]string
	// promptStaticSystem records that the call carries a static (untainted) system
	// message — the data boundary that makes user-role untrusted content the safe
	// pattern (see taint.SinkArgInfo.PromptHasStaticSystem).
	promptStaticSystem bool
}

// after puts the arguments of a call behind those of the calls of the same function before
// it in the statement.
func (d sinkArgDraft) after(before sinkArgDraft, there bool) sinkArgDraft {
	if there {
		d.earlier, before.earlier = before.earlier, nil
		d.earlier = append(d.earlier, before)
	}
	return d
}

// each does something with the arguments of the call and of those before it.
func (d *sinkArgDraft) each(do func(*sinkArgDraft)) {
	do(d)
	for i := range d.earlier {
		do(&d.earlier[i])
	}
}

// extractUnits parses content into unit drafts for the given language. It walks
// only the code regions reported by lexctx, segments them into logical lines
// (joining bracket/paren continuations), and recognizes assignments and calls.
// Deterministic: same bytes in, same units out, in source order.
func extractUnits(lang lexctx.Lang, content []byte) []unitDraft {
	return extractUnitsAt("", lang, content)
}

// extractUnitsAt is extractUnits for a file whose path is known: the path picks
// the grammar a tree-sitter front end parses it with (TypeScript and TSX are
// lexctx.LangJavaScript too).
func extractUnitsAt(path string, lang lexctx.Lang, content []byte) []unitDraft {
	if lang == lexctx.LangRuby {
		content = foldRubyHeredocs(content)
	}
	regions := lexctx.Classify(lang, content)

	switch lang {
	case lexctx.LangPython:
		if treeFrontEnd("python") {
			if units, ok := addressTreeUnits("python", content, regions, nil, nil, extractPython); ok {
				return units
			}
		}
		return extractPython(logicalLines(content, regions, false))
	case lexctx.LangJavaScript:
		// JS statements are `;`-terminated and brace-delimited; only paren/array
		// continuations should merge physical lines, and each logical line is
		// then split on top-level semicolons into separate statements.
		extract := func(lines []logicalLine) []unitDraft {
			return withConstants(langJavaScript, splitSemicolons(lines), extractJavaScript)
		}
		if treeFrontEnd("javascript") {
			tree, lines := treeAndLogicalLines(jsGrammar(path), content, regions, jsStatementKinds, jsBodyKinds)
			if tree != nil {
				units := append(extract(lines), jsIterationUnits(tree, content, regions)...)
				markTreeFixedAddresses(tree, string(content), units)
				return units
			}
		}
		return extract(logicalLines(content, regions, true))
	case lexctx.LangGo:
		// Go gets an AST-precise extractor (go/parser) rather than the lexctx line
		// recognizer: nox is itself Go, so the pure-Go stdlib parser is free,
		// precise, and deterministic. See extract_go.go / docs/design/go-taint.md.
		return extractGo(content)
	case lexctx.LangPHP:
		// PHP uses the line/statement recognizer like Python/JS: statements are
		// `;`-terminated and bodies are brace-delimited, so paren/array
		// continuations merge physical lines and each logical line is split on
		// top-level semicolons. lexctx has already blanked the HTML template shell
		// (non-code), so only real <?php … ?> code reaches the recognizer.
		lines, ok := []logicalLine(nil), false
		if treeFrontEnd("php") {
			lines, ok = phpTreeLines(content, regions)
		}
		if !ok {
			lines = logicalLines(content, regions, true)
		}
		return extractPHP(splitSemicolons(joinChainContinuations(lines, joinAlways, "->")))
	case lexctx.LangJava:
		// Java uses the lexctx line/statement recognizer (no CGo tree-sitter): it is
		// brace-delimited and `;`-terminated like JS, so it shares the
		// logicalLines/splitSemicolons segmentation. See extract_java.go.
		extract := func(lines []logicalLine) []unitDraft {
			return withConstants(langJava, splitSemicolons(splitJavaBlocks(joinChainContinuations(lines, joinAlways))), extractJava)
		}
		if treeFrontEnd("java") {
			if units, ok := addressTreeUnits("java", content, regions, javaStatementKinds, javaBodyKinds, extract); ok {
				return units
			}
		}
		return extract(logicalLines(content, regions, true))
	case lexctx.LangRuby:
		// Ruby uses the lexctx line/statement recognizer like Python. Its `{}` are
		// block/hash delimiters (not statement bodies — those are `def...end`), so
		// braces must NOT force line-merging, matching the JS convention. Ruby
		// statements are newline-terminated, so no semicolon split is needed.
		if treeFrontEnd("ruby") {
			if units, ok := addressTreeUnits("ruby", content, regions, rubyStatementKinds, rubyBodyKinds, extractRuby); ok {
				return units
			}
		}
		return extractRuby(logicalLines(content, regions, true))
	case lexctx.LangRust:
		// Rust uses the line/statement RECOGNIZER (like Python/JS, NOT a real
		// parser — only Go gets go/ast). Braces delimit blocks (so a function body
		// is not collapsed into one logical line) and statements are `;`-terminated,
		// so — like JS — only paren/bracket continuations merge physical lines and
		// each logical line is split on top-level semicolons. Ownership, Result/`?`
		// unwrapping, iterator chains, and macro sinks make line recognition coarse;
		// see extract_rust.go for the honest limits.
		lines, ok := []logicalLine(nil), false
		if treeFrontEnd("rust") {
			lines, ok = rustTreeLines(content, regions)
		}
		if !ok {
			lines = logicalLines(content, regions, true)
		}
		return extractRust(splitSemicolons(joinChainContinuations(lines, joinOnlyBuilders)))
	case lexctx.LangCSharp:
		// C# is brace-delimited like JS: paren/array continuations merge physical
		// lines, then each logical line splits on top-level semicolons into
		// statements. Unlike JS it recognizes method headers for per-method units.
		extract := func(lines []logicalLine) []unitDraft { return extractCSharp(splitSemicolons(lines)) }
		if treeFrontEnd("csharp") {
			if units, ok := addressTreeUnits("csharp", content, regions, csharpStatementKinds, csharpBodyKinds, extract); ok {
				return units
			}
		}
		return extract(logicalLines(content, regions, true))
	case lexctx.LangCPP:
		// C/C++ is brace-delimited and `;`-terminated like C#: paren/array
		// continuations merge physical lines, then each logical line splits on
		// top-level semicolons into statements. Function definitions are recognized
		// for per-function units (with params), and `::` is normalized to `.` inside
		// extractCPP so scope-resolved calls match the catalog. See extract_cpp.go.
		switch ext := strings.ToLower(filepath.Ext(path)); {
		case ext == ".c" && treeFrontEnd("c"):
			if lines, ok := cTreeLines(content, regions); ok {
				return extractCPP(splitSemicolons(lines))
			}
		case (ext == ".cpp" || ext == ".cc" || ext == ".cxx") && treeFrontEnd("cpp"):
			if lines, ok := cppTreeLines(content, regions); ok {
				return extractCPP(splitSemicolons(lines))
			}
		}
		return extractCPP(splitSemicolons(logicalLines(content, regions, true)))
	case lexctx.LangPerl:
		// Perl uses the line/statement RECOGNIZER (no CGo interpreter). Statements
		// are `;`-terminated and sub bodies are brace-delimited, so — like PHP/JS —
		// only paren/bracket continuations merge physical lines and each logical
		// line is split on top-level semicolons. Perl's dynamic dispatch, sigil
		// magic, and context-sensitive syntax make line recognition coarse; see
		// extract_perl.go for the honest limits (recall is moderate by design).
		return extractPerl(splitSemicolons(logicalLinesJoined(content, regions, true, nil, trailingOperatorJoins(content, regions, perlContinuation))))
	case lexctx.LangScala:
		// Scala is brace-delimited like Java/C#: braces delimit blocks (so a method
		// body is not collapsed into one logical line) and paren/bracket
		// continuations merge physical lines. Statements are newline-terminated but
		// a `;` may pack several onto one line, so — like Java — each logical line is
		// split on top-level semicolons. It recognizes `def` headers for per-method
		// units. See extract_scala.go.
		if treeFrontEnd("scala") {
			if lines, ok := scalaTreeLines(content, regions); ok {
				return extractScala(splitSemicolons(lines))
			}
		}
		return extractScala(splitSemicolons(logicalLines(content, regions, true)))
	case lexctx.LangKotlin:
		// Kotlin is brace-delimited like Java/JS: paren/array continuations merge
		// physical lines, then each logical line splits on top-level semicolons.
		// Kotlin statements are usually newline-terminated (semicolons optional),
		// so the split only affects the rare `a; b` line; it recognizes `fun`
		// headers for per-function units. See extract_kotlin.go.
		lines, ok := []logicalLine(nil), false
		if treeFrontEnd("kotlin") {
			lines, ok = kotlinTreeLines(content, regions)
		}
		if !ok {
			lines = logicalLines(content, regions, true)
		}
		return withConstants(langKotlin, splitSemicolons(joinChainContinuations(lines, joinAlways)), extractKotlin)
	case lexctx.LangShell:
		// Shell is command-oriented and paren-less. Statements are newline- or
		// `;`-terminated; `{}`/`()` delimit function bodies (not continuations), so
		// braces are treated as blocks (like Ruby). A dedicated recognizer handles
		// shell's `var=value` assignments and space-separated command calls — the
		// shared paren/comma recognizer does not fit shell syntax. See
		// extract_shell.go for the honest limits (recall is the lowest of any
		// language: word-splitting and dynamic constructs a flat recognizer cannot
		// follow).
		return extractShell(splitSemicolons(logicalLines(content, regions, true)))
	case lexctx.LangPowerShell:
		// PowerShell uses the line/statement RECOGNIZER (no CGo parser). Statements
		// are newline-terminated (like Ruby/Python), and `{}` delimit script blocks
		// and function bodies — so braces must NOT force line-merging (a function
		// body would collapse into one logical line); only paren/bracket
		// continuations merge physical lines. A semicolon can separate statements on
		// one line, so the logical lines are also split on top-level semicolons.
		return extractPowerShell(splitSemicolons(logicalLinesJoined(content, regions, true, nil, trailingOperatorJoins(content, regions, powerShellContinuation))))
	case lexctx.LangSwift:
		// Swift is brace-delimited like C#/JS: paren/array continuations merge
		// physical lines, then each logical line splits on top-level semicolons.
		// Like C# it recognizes `func` headers for per-function units (and their
		// internal parameter binding names). See extract_swift.go.
		if treeFrontEnd("swift") {
			if lines, ok := swiftTreeLines(content, regions); ok {
				return extractSwift(splitSemicolons(lines))
			}
		}
		return extractSwift(splitSemicolons(logicalLines(content, regions, true)))
	case lexctx.LangObjC:
		// Objective-C is C at its core: brace-delimited and `;`-terminated, so —
		// like C/C++ — paren/array continuations merge physical lines and each
		// logical line splits on top-level semicolons. The extractor rewrites bracket
		// message sends `[recv sel:arg]` to dotted calls `recv.sel(arg)` before the
		// shared recognizer, and recognizes both C function and ObjC method
		// definitions for per-scope units. See extract_objc.go.
		return extractObjC(splitSemicolons(logicalLinesJoined(content, regions, true, nil, trailingOperatorJoins(content, regions, objcContinuation))))
	case lexctx.LangLua:
		// Lua uses the line/statement RECOGNIZER (no CGo interpreter). `{}` are
		// table constructors, NOT statement bodies — function/if/for bodies are
		// delimited by keywords and closed by `end` — so braces must NOT force
		// line-merging (a function body would collapse into one logical line);
		// only paren/bracket continuations merge physical lines. Statements are
		// newline-terminated, but a `;` may separate several on one line, so the
		// logical lines are also split on top-level semicolons. A per-line
		// normalization rewrites the `obj:method()` method-call colon to `.` so
		// the shared recognizer and catalog suffix-matching see `obj.method`.
		return extractLua(splitSemicolons(logicalLinesJoined(content, regions, true, nil, trailingOperatorJoins(content, regions, luaContinuation))))
	case lexctx.LangClojure:
		// Clojure is a Lisp: prefix s-expressions `(fn arg …)`, `(def x v)`,
		// `(let [x v] …)` — very different from the assignment/call line model the
		// shared recognizer assumes. A dedicated paren-aware FORM recognizer walks
		// the code-only byte stream (strings/comments already blanked by lexctx) and
		// emits the shared unitDraft IR: `(def NAME expr)` / `(let [NAME expr …])`
		// bindings and `(CALLEE args…)` calls. Recall is the LOWEST of any language
		// by design — threading macros, HOFs, and destructuring are beyond a form
		// recognizer; see extract_clojure.go for the honest limits.
		return extractClojure(content, regions)
	case lexctx.LangElixir:
		// Elixir uses the line/statement RECOGNIZER (no CGo parser). Scoping is by
		// `def`/`defp ... do ... end` (like Ruby's `def...end`), so `{}` are map/
		// struct/binary delimiters — NOT statement bodies — and must NOT force
		// line-merging; only paren/bracket continuations merge physical lines.
		// Statements are newline-terminated, and a `;` can pack several onto one
		// line, so the logical lines are also split on top-level semicolons. The
		// pipe operator `|>` and pattern-matching make recall lower (documented in
		// extract_elixir.go and testdata/precision-suite-elixir/README.md).
		return extractElixir(splitSemicolons(logicalLinesJoined(content, regions, true, nil, trailingOperatorJoins(content, regions, elixirContinuation))))
	case lexctx.LangDart:
		// Dart is brace-delimited like Java/Kotlin: paren/array continuations merge
		// physical lines, then each logical line splits on top-level semicolons.
		// Dart statements are `;`-terminated and method/function bodies are
		// brace-delimited, so it recognizes headers for per-function units (with
		// params). See extract_dart.go.
		return withConstants(langDart, splitSemicolons(logicalLinesJoined(content, regions, true, dartBlockWords, trailingOperatorJoins(content, regions, dartContinuation))), extractDart)
	case lexctx.LangGroovy:
		// Groovy is brace-delimited like Java/Kotlin/Groovy-on-the-JVM: paren/array
		// continuations merge physical lines, then each logical line splits on
		// top-level semicolons. Groovy statements are usually newline-terminated
		// (semicolons optional), so the split only affects the rare `a; b` line; it
		// recognizes `def`/typed method headers for per-method units. See
		// extract_groovy.go.
		return extractGroovy(splitSemicolons(logicalLinesJoined(content, regions, true, nil, trailingOperatorJoins(content, regions, groovyContinuation))))
	default:
		return nil
	}
}

// logicalLine is a source line paired with the code-only text used for
// recognition. Text has strings and comments blanked to spaces so token
// scanning never trips on an operator or paren that lives inside a literal,
// while byte offsets (and therefore the 1-based line number) stay aligned.
type logicalLine struct {
	line int    // 1-based line number where this logical line starts
	code string // code-only text of the logical line (literals blanked)
	raw  string // original text (used to read variable names verbatim)
	// ended: splitSemicolons took a semicolon off its end.
	ended bool
}

// conditionGuard recognizes a branch header — `if (…)`, `} else if (…)`,
// `elseif (…)`, `while (…)` — and returns the calls and variables its condition
// reads, for the extractors that otherwise skip control-flow lines as
// scaffolding. The whole remainder of the line is read, so a one-line
// `if (!p.startsWith(base)) { return; }` contributes its body's calls too; that
// is harmless, since only catalog checks are ever read from a guard.
func conditionGuard(lang langKind, ll logicalLine) (stmtDraft, bool) {
	code := strings.TrimSpace(ll.code)
	code = strings.TrimSpace(strings.TrimPrefix(code, "}"))
	code = strings.TrimSpace(strings.TrimPrefix(code, "else"))
	var rest string
	for _, kw := range []string{"elseif", "if", "while"} {
		if strings.HasPrefix(code, kw) && len(code) > len(kw) && (code[len(kw)] == '(' || code[len(kw)] == ' ') {
			rest = code[len(kw):]
			break
		}
	}
	if strings.TrimSpace(rest) == "" {
		return stmtDraft{}, false
	}
	off := strings.Index(ll.code, rest)
	raw := rest
	if off >= 0 && off+len(rest) <= len(ll.raw) {
		raw = ll.raw[off : off+len(rest)]
	}
	g := stmtDraft{line: ll.line}
	calls := extractCalls(lang, rest, raw)
	reads := map[string]struct{}{}
	for _, id := range freeIdentifiers(lang, rest) {
		reads[id] = struct{}{}
	}
	for i := range calls {
		g.calls = append(g.calls, calls[i].callee)
		for _, v := range argInfo(lang, calls[i]).taintedArgVars {
			reads[v] = struct{}{}
		}
	}
	for r := range reads {
		g.reads = append(g.reads, r)
	}
	sortStrings(g.reads)
	if len(g.calls) == 0 {
		return stmtDraft{}, false
	}
	return g, true
}

// logicalLines splits content into logical lines: physical lines merged while
// brackets/parens/braces are unbalanced (so a multi-line call is one unit) and
// while a line ends in a backslash continuation. The code view blanks every
// non-code byte to a space, preserving offsets so a call spanning a string is
// still recognized by its code parentheses.
func logicalLines(content []byte, regions []lexctx.Region, bracesAreBlocks bool) []logicalLine {
	return logicalLinesWith(content, regions, bracesAreBlocks, nil)
}

// logicalLinesWith is logicalLines for a language with block-opening words of
// its own: a brace directly after one of blockWords, inside parens, opens a
// function body (see bracketNest).
func logicalLinesWith(content []byte, regions []lexctx.Region, bracesAreBlocks bool, blockWords map[string]bool) []logicalLine {
	return logicalLinesJoined(content, regions, bracesAreBlocks, blockWords, nil)
}

// logicalLinesJoined is logicalLinesWith with one more reason to continue a
// line: joinAfter(n) reports that physical line n (1-based) and the next are
// one statement, as a parse tree knows and bracket counting cannot.
func logicalLinesJoined(content []byte, regions []lexctx.Region, bracesAreBlocks bool, blockWords map[string]bool, joinAfter func(line int) bool) []logicalLine {
	// codeMask is content with non-code bytes replaced by spaces (newlines kept
	// so line counting stays correct).
	codeMask := make([]byte, len(content))
	for i := range content {
		if content[i] == '\n' {
			codeMask[i] = '\n'
			continue
		}
		if lexctx.KindAt(regions, i) == lexctx.KindCode {
			codeMask[i] = content[i]
		} else {
			codeMask[i] = ' '
		}
	}

	var out []logicalLine
	lineNo := 1
	depth := 0
	nest := bracketNest{words: blockWords}
	var codeBuf, rawBuf strings.Builder
	startLine := 1
	flush := func() {
		if strings.TrimSpace(codeBuf.String()) != "" || strings.TrimSpace(rawBuf.String()) != "" {
			out = append(out, logicalLine{line: startLine, code: codeBuf.String(), raw: rawBuf.String()})
		}
		codeBuf.Reset()
		rawBuf.Reset()
	}

	i := 0
	n := len(content)
	lineStart := true
	// sep: a continuation is pending, and the next physical line is joined
	// to this one with a space, so tokens do not glue.
	sep := false
	for i < n {
		// Read one physical line [i, eol).
		eol := i
		for eol < n && content[eol] != '\n' {
			eol++
		}
		codeSeg := string(codeMask[i:eol])
		rawSeg := string(content[i:eol])
		if lineStart {
			startLine = lineNo
		}
		if sep {
			// A member access continued on the next line (`db\n  .query(q)`)
			// joins with no space, so the chain reads db.query. Only where a
			// tree said the lines are one statement (joinAfter set): the line
			// segmenters for other languages are unchanged.
			if k := len(codeSeg) - len(strings.TrimLeft(codeSeg, " \t")); joinAfter != nil && k <= len(rawSeg) &&
				(strings.HasPrefix(codeSeg[k:], ".") || strings.HasPrefix(codeSeg[k:], "?.")) {
				codeSeg, rawSeg = codeSeg[k:], rawSeg[k:]
				// And the end of the line before: trailing blanks, or a comment
				// blanked to spaces in the code view, would split the chain too.
				// Cut by the count measured on the code view, from both views,
				// so they stay byte-aligned (as joinChainContinuations does).
				code, raw := codeBuf.String(), rawBuf.String()
				if cut := len(code) - len(strings.TrimRight(code, " \t")); len(code) == len(raw) && cut > 0 {
					codeBuf.Reset()
					rawBuf.Reset()
					codeBuf.WriteString(code[:len(code)-cut])
					rawBuf.WriteString(raw[:len(raw)-cut])
				}
			} else {
				codeBuf.WriteByte(' ')
				rawBuf.WriteByte(' ')
			}
			sep = false
		}
		codeBuf.WriteString(codeSeg)
		rawBuf.WriteString(rawSeg)

		continued := false
		if bracesAreBlocks {
			continued = nest.feed(codeSeg)
		} else {
			depth += bracketDelta(codeSeg, bracesAreBlocks)
			continued = depth > 0
		}
		backslashCont := strings.HasSuffix(strings.TrimRight(codeSeg, " \t"), "\\")
		if joinAfter != nil && joinAfter(lineNo) {
			continued = true
		}

		if !continued && !backslashCont {
			flush()
			depth = 0
			lineStart = true
		} else {
			// Continue onto the next physical line (see sep).
			sep = true
			lineStart = false
		}

		i = eol + 1
		lineNo++
	}
	flush()
	return out
}

// bracketNest tracks open brackets across the physical lines of a
// brace-block language, to decide whether a line continues onto the next.
//
// Parens and square brackets continue a statement: a call or a list spanning
// lines is one logical line. Braces delimit blocks and are ignored -- except
// inside parens, where one of two things happens. An object literal
// (`res.json({`) continues the call it is an argument of. A function body
// (`app.get("/", (req, res) => {`, `function (req, res) {`, `run(() -> {`)
// ends the line: the body's statements are statements of their own. Before
// this, the body was merged into the call around it, so an inline Express
// handler -- the ordinary way to write one -- was a single "statement" with
// no assignment in it, and nothing inside it was ever found.
type bracketNest struct {
	stack []byte // '(' '[' , 'b' block brace, 'l' literal brace
	prev  byte   // the last non-space token: a punctuation byte, or 'a' for a word
	word  string // that word, when prev is 'a'
	cur   []byte // the identifier being read
	// words are block-opening words beyond blockKeywords, for one language.
	words map[string]bool
}

// blockKeywords open a block with a brace that follows them directly.
var blockKeywords = map[string]bool{"else": true, "try": true, "finally": true, "do": true}

// feed consumes one physical line and reports whether the logical line
// continues onto the next.
func (n *bracketNest) feed(code string) bool {
	for i := 0; i < len(code); i++ {
		c := code[i]
		if isIdentPart(c) {
			n.cur = append(n.cur, c)
			continue
		}
		if len(n.cur) > 0 {
			n.word, n.prev, n.cur = string(n.cur), 'a', n.cur[:0]
		}
		switch c {
		case '(', '[':
			n.stack = append(n.stack, c)
		case ')', ']':
			n.pop(func(k byte) bool { return k == '(' || k == '[' })
		case '{':
			// A brace matters only inside a paren or bracket.
			if len(n.stack) > 0 {
				kind := byte('l')
				if n.prev == ')' || n.prev == '>' || (n.prev == 'a' && (blockKeywords[n.word] || n.words[n.word])) {
					kind = 'b'
				}
				n.stack = append(n.stack, kind)
			}
		case '}':
			if len(n.stack) > 0 {
				n.pop(func(k byte) bool { return k == 'b' || k == 'l' })
			}
		}
		if c != ' ' && c != '\t' {
			n.prev, n.word = c, ""
		}
	}
	if len(n.cur) > 0 {
		n.word, n.prev, n.cur = string(n.cur), 'a', n.cur[:0]
	}
	return len(n.stack) > 0 && n.stack[len(n.stack)-1] != 'b'
}

// pop removes brackets down to and including the innermost one of the kind
// match accepts; an unmatched closer is ignored.
func (n *bracketNest) pop(match func(byte) bool) {
	for i := len(n.stack) - 1; i >= 0; i-- {
		if match(n.stack[i]) {
			n.stack = n.stack[:i]
			return
		}
	}
}

// bracketDelta returns the net change in continuation-bracket depth for a code
// segment. Parens and square brackets always count (a call or list spanning
// lines is one logical line). Braces count only when bracesAreBlocks is false
// (Python dict/set literals); for languages where `{}` delimits blocks and
// object literals (JS), braces must NOT force line merging or an entire function
// body would collapse into one logical line. Literals are already blanked, so
// every bracket here is real code.
func bracketDelta(code string, bracesAreBlocks bool) int {
	d := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[':
			d++
		case ')', ']':
			d--
		case '{':
			if !bracesAreBlocks {
				d++
			}
		case '}':
			if !bracesAreBlocks {
				d--
			}
		}
	}
	return d
}

// joinChainContinuations merges a line that opens with a member-access
// operator into the statement above it. A fluent call chain is conventionally
// written one call per line:
//
//	chatClient.prompt()
//	    .user(question)
//	    .call()
//
// and the bracket-balance merge in logicalLines cannot see that the first line
// is unfinished, because every paren on it is closed. Without this each
// `.user(question)` line was a statement of its own with no receiver and no
// assignment, so a value reaching a builder (a model request, a SQL builder)
// never reached the variable the builder was assigned to.
//
// gate decides, per statement so far, whether a continuation may join it. extra
// lists continuation operators beyond ".": PHP's "->". A line merges only
// when the line above it does not end a statement or open/close a block
// (';', '{', '}'), so a leading '.' after a block is never glued onto it.
// Range operators (".." and "...", Rust and Kotlin) are not member access.
func joinChainContinuations(lines []logicalLine, gate func(head string) bool, extra ...string) []logicalLine {
	out := make([]logicalLine, 0, len(lines))
	for _, ll := range lines {
		if len(out) > 0 && opensWithMemberAccess(ll.code, extra) && !endsStatementOrBlock(out[len(out)-1].code) && gate(out[len(out)-1].code) {
			prev := &out[len(out)-1]
			// No separator: the call-chain flattener reads `prompt()` followed
			// directly by `.user(` as one chain, and breaks it at whitespace.
			//
			// The code and raw views are byte-aligned (a comment is blanked to
			// spaces in code but kept in raw), and later stages rely on that. So
			// whitespace is trimmed by the COUNT measured on the code view and
			// removed from both; trimming each view by its own content would drop
			// a trailing comment from one and not the other.
			cut := len(prev.code) - len(strings.TrimRight(prev.code, " \t"))
			lead := len(ll.code) - len(strings.TrimLeft(ll.code, " \t"))
			if len(prev.raw) == len(prev.code) && len(ll.raw) == len(ll.code) {
				prev.code = prev.code[:len(prev.code)-cut] + ll.code[lead:]
				prev.raw = prev.raw[:len(prev.raw)-cut] + ll.raw[lead:]
			} else {
				prev.code = strings.TrimRight(prev.code, " \t") + strings.TrimSpace(ll.code)
				prev.raw = strings.TrimRight(prev.raw, " \t") + strings.TrimSpace(ll.raw)
			}
			continue
		}
		out = append(out, ll)
	}
	return out
}

// joinAlways joins every continuation line.
func joinAlways(string) bool { return true }

// joinOnlyBuilders joins a continuation only onto a statement that begins a
// derive_builder request (`CreateChatCompletionRequestArgs::default()`, the
// shape async-openai's requests take).
//
// Rust is gated because joining moves a finding to the statement's first line,
// and Rust's existing taint rules key on the line of the call that carries the
// value: `Command::new("sh")` / `.arg("-c")` / `.arg(format!(..))` is reported
// on the `.arg` line, and the precision suite pins that. A builder request has
// no such rule, and its flow is invisible unless the chain is one statement.
func joinOnlyBuilders(head string) bool {
	return strings.Contains(head, "Args::default()") || strings.Contains(head, "Args::default ()")
}

func opensWithMemberAccess(code string, extra []string) bool {
	t := strings.TrimSpace(code)
	if strings.HasPrefix(t, "..") {
		return false
	}
	if strings.HasPrefix(t, ".") || strings.HasPrefix(t, "?.") {
		return true
	}
	for _, op := range extra {
		if strings.HasPrefix(t, op) {
			return true
		}
	}
	return false
}

func endsStatementOrBlock(code string) bool {
	t := strings.TrimRight(code, " \t")
	return t == "" || strings.HasSuffix(t, ";") || strings.HasSuffix(t, "{") || strings.HasSuffix(t, "}")
}

// splitSemicolons splits each logical line on top-level (non-bracketed)
// semicolons into separate logical lines, preserving the starting line number.
// JS packs multiple statements per line (`const x = a; foo(x);`) and this makes
// each its own recognizable statement. The code and raw views stay aligned
// because both are sliced at the same offsets.
func splitSemicolons(lines []logicalLine) []logicalLine {
	var out []logicalLine
	for _, ll := range lines {
		depth := 0
		start := 0
		emit := func(end int, ended bool) {
			codeSeg := ll.code[start:end]
			rawSeg := ll.raw[start:end]
			if strings.TrimSpace(codeSeg) != "" || strings.TrimSpace(rawSeg) != "" {
				out = append(out, logicalLine{line: ll.line, code: codeSeg, raw: rawSeg, ended: ended})
			} else if ended && len(out) > 0 { // it stands on a line of its own
				out[len(out)-1].ended = true
			}
		}
		aligned := len(ll.code) == len(ll.raw)
		for i := 0; i < len(ll.code); i++ {
			switch ll.code[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case ';':
				if depth == 0 && aligned {
					emit(i, true)
					start = i + 1
				}
			}
		}
		if aligned {
			emit(len(ll.code), false)
		} else {
			out = append(out, ll)
		}
	}
	return out
}
