package engine

import (
	"regexp"
	"slices"
	"strings"
)

// extractPython turns Python logical lines into unit drafts. Function bodies
// (`def name(...):`) become their own units keyed by name; everything else
// accumulates into the module-level unit (funcName ""). Scoping is by `def`
// only — a class body folds into the enclosing unit. A def's unit ends at the
// first line indented no deeper than its header (see scopestack.go).
func extractPython(lines []logicalLine) []unitDraft {
	// Literal-keyed containers become one variable per key; see keyed.go.
	rewriteKeyedContainers(langPython, lines)
	counts := !slices.ContainsFunc(lines, mayOwnEnumerate)
	module := &unitDraft{funcName: ""}
	units := []*unitDraft{module}
	scopes := newScopeStack(module)
	var blocks pyBlocks
	// Dead-branch pruning; see pydead.go.
	single := pySingleAssigned(lines)
	env := pyConstEnv{}
	chains := map[int]*pyChain{}
	// The decorators directly above the next def: a route decorator makes the
	// function's parameters request values (see framework_params.go).
	var decorators []string

	for _, ll := range lines {
		code := ll.code
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		isDecorator := strings.HasPrefix(trimmed, "@")
		if isDecorator {
			decorators = append(decorators, strings.TrimSpace(ll.raw))
		}
		indent := pyIndent(ll.raw)
		cur := scopes.dedent(indent)
		blocks.enter(indent)
		if !strings.HasPrefix(trimmed, "elif") && !strings.HasPrefix(trimmed, "else") {
			delete(chains, indent)
		}
		dead := blocks.dead()
		if name, params, ok := pyDefHeader(trimmed); ok {
			u := &unitDraft{funcName: name, params: params, headerLine: ll.line,
				requestBound: pyRequestBound(trimmed, decorators)}
			decorators = nil
			seedRequestBoundParams(u)
			units = append(units, u)
			scopes.pushIndent(u, indent)
			blocks.open(indent, false)
			continue
		}
		if !isDecorator {
			decorators = nil
		}
		if dead {
			// Inside a branch that cannot run: nothing here is a statement,
			// and a nested header is dead too.
			if strings.HasSuffix(trimmed, ":") {
				blocks.openState(indent, branchDead, nil)
			}
			continue
		}
		conditional := blocks.conditional()
		if strings.HasSuffix(trimmed, ":") {
			if state, ours := resolveHeader(trimmed, ll, indent, chains, blocks.innermostMatch(), env); ours {
				// The header's own condition still runs (`if os.system(c):`
				// is a sink); only its body is resolved.
				if st, ok := recognizeStatement(langPython, ll); ok {
					st.conditional = conditional
					cur.stmts = append(cur.stmts, st)
				}
				blocks.openState(indent, state, chains[indent])
				continue
			}
		}
		// `for k, v in items:` binds each target name from the iterated value,
		// on every iteration the body may run.
		for _, b := range pyForBindings(ll, counts) {
			if st, ok := recognizeStatement(langPython, b); ok {
				st.conditional = true
				st.fieldBinding = true
				cur.stmts = append(cur.stmts, st)
			}
		}
		ll = rewriteConstTernary(ll, env)
		if st, ok := pyReturnStatement(langPython, ll); ok {
			st.conditional = conditional
			cur.stmts = append(cur.stmts, st)
			continue
		}
		if st, ok := recognizeStatement(langPython, ll); ok {
			st.conditional = conditional
			cur.stmts = append(cur.stmts, st)
			if single[st.assigns] {
				if eq := strings.Index(ll.code, "="); eq >= 0 {
					if v, ok := evalPyConst(pyEvalText(ll, eq+1, len(ll.code)), env); ok {
						env[st.assigns] = v
					}
				}
			}
		}
		if strings.HasSuffix(trimmed, ":") {
			blocks.open(indent, pyConditionalHeader(trimmed))
		}
	}

	out := make([]unitDraft, 0, len(units))
	for _, u := range units {
		out = append(out, *u)
	}
	return out
}

// pyDefHeader returns the function name and its positional parameter names if
// trimmed is a def header. `async def` is handled too. Parameters are the
// bare identifier names in declaration order; `self`/`cls` are kept (their
// position still matters for argument mapping) but *args/**kwargs, defaults, and
// type annotations are stripped to the bare name. Returns ("", nil, false) for
// anything else. The parameter list underpins interprocedural summaries — a
// caller's Nth argument binds the callee's Nth parameter.
func pyDefHeader(trimmed string) (name string, params []string, ok bool) {
	rest := trimmed
	if strings.HasPrefix(rest, "async ") {
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "async "))
	}
	if !strings.HasPrefix(rest, "def ") {
		return "", nil, false
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, "def "))
	paren := strings.IndexByte(rest, '(')
	if paren <= 0 {
		return "", nil, false
	}
	name = strings.TrimSpace(rest[:paren])
	closeParen := matchParen(rest, paren)
	if closeParen < 0 {
		// Malformed / continued header: name only, no params (fail safe).
		return name, nil, true
	}
	params = parsePythonParams(rest[paren+1 : closeParen])
	return name, params, true
}

// parsePythonParams splits a Python parameter list into bare positional
// parameter names in order. It strips default values (`x=1`), type annotations
// (`x: int`), and the `*`/`**` variadic markers, and drops a bare `*` / `/`
// separator. Best-effort and deterministic; an unparsable slot is skipped rather
// than guessed (fail safe: a missed parameter only weakens a summary, never
// fabricates a flow).
func parsePythonParams(inner string) []string {
	parts := splitTopLevelArgs(inner)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "*" || p == "/" {
			continue
		}
		p = strings.TrimLeft(p, "*") // *args / **kwargs → args / kwargs
		if i := strings.IndexAny(p, "=:"); i >= 0 {
			p = strings.TrimSpace(p[:i])
		}
		if isSimpleIdent(p) {
			out = append(out, p)
		}
	}
	return out
}

// matchParen returns the index of the ')' matching the '(' at open, or -1 if
// unbalanced within s. Literals in a def header are rare; this is a plain
// bracket scan over the already code-only header text.
func matchParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// pyReturnStatement recognizes a `return <expr>` line and produces a stmtDraft
// whose `returns` lists the variable names in the returned expression, while
// still capturing the calls and reads inside the expression (so a
// `return os.system(x)` is both a sink read AND a return). A bare `return` (no
// expression) or `return <constant>` yields a statement with empty returns.
// Reports ok=false for any line that is not a return.
func pyReturnStatement(lang langKind, ll logicalLine) (stmtDraft, bool) {
	trimmed := strings.TrimSpace(ll.code)
	if rest, ok := strings.CutPrefix(trimmed, "return"); !ok || rest != "" && isIdentPart(rest[0]) {
		return stmtDraft{}, false
	}
	// Build the expression logical line by blanking the leading `return` keyword
	// in both views, preserving offsets so recognizeStatement's alignment holds.
	kw := strings.Index(ll.code, "return")
	exprCode := ll.code
	exprRaw := ll.raw
	if kw >= 0 && kw+len("return") <= len(exprCode) {
		exprCode = blankRange(exprCode, kw, kw+len("return"))
		if kw+len("return") <= len(exprRaw) {
			exprRaw = blankRange(exprRaw, kw, kw+len("return"))
		}
	}
	inner := logicalLine{line: ll.line, code: exprCode, raw: exprRaw}
	st, ok := recognizeStatement(lang, inner)
	if !ok {
		// A bare `return` still needs a statement so the analyzer sees the line;
		// it carries no reads and no returns.
		return stmtDraft{line: ll.line, sinkArgs: map[string]sinkArgDraft{}, isReturn: true, returnsArgv: pyArgv(inner)}, true
	}
	// The returned variables are exactly the free identifiers of the expression
	// (its Reads already collects them). A return never assigns.
	st.assigns = ""
	st.returns = append([]string(nil), st.reads...)
	st.isReturn = true
	st.returnsArgv = pyArgv(inner)
	return st, true
}

// pyArgv reports a line that is a list whose first element is a literal and names no shell.
func pyArgv(ll logicalLine) bool {
	if len(ll.code) != len(ll.raw) {
		return false
	}
	code := strings.TrimRight(ll.code, " \t\n;")
	raw := strings.TrimLeft(ll.raw[:len(code)], " \t\n")
	code = code[len(code)-len(raw):]
	if !strings.HasPrefix(code, "[") {
		return false
	}
	depth := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '[':
			depth++
		case ']':
			depth--
		}
		if depth == 0 && i < len(code)-1 {
			return false // something is done with the list
		}
	}
	if depth != 0 {
		return false
	}
	_, program, ok := firstArgViews(code[1:len(code)-1], raw[1:len(raw)-1])
	return ok && oneLiteral.MatchString(program) && !namesShellProgram(program)
}

// oneLiteral is a text and nothing else: no comment, no second part, no f-string.
var oneLiteral = regexp.MustCompile(`^\s*(?:"[^"\\]+"|'[^'\\]+')\s*$`)

// blankRange returns s with bytes [start,end) replaced by spaces, preserving
// length and offsets so aligned code/raw views stay aligned.
func blankRange(s string, start, end int) string {
	if start < 0 || end > len(s) || start >= end {
		return s
	}
	b := []byte(s)
	for i := start; i < end; i++ {
		b[i] = ' '
	}
	return string(b)
}

// pyBlocks tracks the Python blocks enclosing the current line, by indentation,
// so a statement can be marked conditional: inside an if/elif/else, a loop, or
// a try/except branch, it may not run (see taint.Statement.Conditional).
type pyBlocks struct{ stack []pyBlock }

type pyBlock struct {
	indent      int
	conditional bool
	dead        bool
	chain       *pyChain // a match block's subject, for its case arms
}

// openState records a resolved branch header (see pydead.go).
func (b *pyBlocks) openState(indent int, state branchState, chain *pyChain) {
	blk := pyBlock{indent: indent}
	switch state {
	case branchDead:
		blk.dead = true
	case branchMaybe:
		blk.conditional = true
	}
	if chain != nil && chain.kind == 'm' {
		blk.chain = chain
	}
	b.stack = append(b.stack, blk)
}

// dead reports whether any enclosing block provably never runs.
func (b *pyBlocks) dead() bool {
	for _, blk := range b.stack {
		if blk.dead {
			return true
		}
	}
	return false
}

// innermostMatch returns the chain of the nearest enclosing match block.
func (b *pyBlocks) innermostMatch() *pyChain {
	if n := len(b.stack); n > 0 {
		return b.stack[n-1].chain
	}
	return nil
}

// enter closes every block the line at indent is not inside.
func (b *pyBlocks) enter(indent int) {
	for len(b.stack) > 0 && b.stack[len(b.stack)-1].indent >= indent {
		b.stack = b.stack[:len(b.stack)-1]
	}
}

// open records a block header at indent; its body is the lines indented
// further.
func (b *pyBlocks) open(indent int, conditional bool) {
	b.stack = append(b.stack, pyBlock{indent: indent, conditional: conditional})
}

// conditional reports whether any enclosing block may skip its body.
func (b *pyBlocks) conditional() bool {
	for _, blk := range b.stack {
		if blk.conditional {
			return true
		}
	}
	return false
}

// pyIndent is the width of a line's leading whitespace. Python requires a file
// to be consistent in how it indents, so comparing widths within one file is
// enough; a tab counts as one, like a space.
func pyIndent(raw string) int {
	return len(raw) - len(strings.TrimLeft(raw, " \t"))
}

// pyConditionalHeader reports whether a block header's body may not run: an
// if/elif/else, a for/while loop (including its else), a try's except/else
// branch, or a match case. `try:` itself, `finally:`, `with`, `def` and
// `class` bodies always run.
func pyConditionalHeader(trimmed string) bool {
	head := strings.TrimPrefix(trimmed, "async ")
	for _, kw := range []string{"if ", "if(", "elif ", "elif(", "else:", "for ", "while ", "while(", "except", "case "} {
		if strings.HasPrefix(head, kw) {
			return true
		}
	}
	return false
}

// pyForHeader is a for loop header: the target and the iterated expression.
var pyForHeader = regexp.MustCompile(`^(\s*(?:async\s+)?for\s+)(.+?)\s+in\s+(.+):\s*$`)

var (
	enumerateRe  = regexp.MustCompile(`(\b(?:def|class)\s+)?\benumerate\b\s*(\(?)`)
	importsAll   = regexp.MustCompile(`\bimport\s*\*`)
	enumerateStr = regexp.MustCompile(`["']enumerate["']`)
)

// mayOwnEnumerate reports a line that may give the file an enumerate of its own. Python can
// bind a name only where no bracket follows it, or behind def and class.
func mayOwnEnumerate(ll logicalLine) bool {
	return importsAll.MatchString(ll.code) || enumerateStr.MatchString(ll.raw) ||
		slices.ContainsFunc(enumerateRe.FindAllStringSubmatch(ll.code, -1), func(m []string) bool { return m[1] != "" || m[2] == "" })
}

// countsFirst reports `n, x` in `enumerate(…)`, where the first name alone holds the number.
func countsFirst(targets, expr string) bool {
	if strings.HasPrefix(targets, "(") && matchParen(targets, 0) == len(targets)-1 {
		targets = targets[1 : len(targets)-1]
	}
	first, _, several := strings.Cut(targets, ",")
	return several && isSimpleIdent(strings.TrimSpace(first)) && strings.HasPrefix(expr, "enumerate(") && matchParen(expr, len("enumerate")) == len(expr)-1
}

// pyForBindings returns one assignment per target name of a `for` header,
// each from the iterated expression: `for k, v in d.items():` binds k and v
// from d.items(). The lines keep the header's offsets so a call in the
// expression is read where it was written. The number that enumerate counts with, if counts
// says that it is Python's own, gets none: it keeps what the name held before (#1521).
func pyForBindings(ll logicalLine, counts bool) []logicalLine {
	m := pyForHeader.FindStringSubmatchIndex(ll.code)
	if m == nil {
		return nil
	}
	targets := strings.Trim(strings.TrimSpace(ll.code[m[4]:m[5]]), "()[]")
	exprCode := ll.code[m[6]:m[7]]
	exprRaw := exprCode
	if len(ll.raw) == len(ll.code) {
		exprRaw = ll.raw[m[6]:m[7]]
	}
	var out []logicalLine
	for i, t := range strings.Split(targets, ",") {
		if i == 0 && counts && countsFirst(strings.TrimSpace(ll.code[m[4]:m[5]]), strings.TrimSpace(exprCode)) {
			continue
		}
		name := strings.Trim(strings.TrimSpace(t), "()[]* ")
		if !isSimpleIdent(name) {
			continue
		}
		out = append(out, logicalLine{line: ll.line, code: name + " = " + exprCode, raw: name + " = " + exprRaw})
	}
	return out
}
