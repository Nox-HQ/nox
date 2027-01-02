package taint

import "sort"

// NameAt is a name on a line.
type NameAt struct {
	Name string
	Line int
}

// Statement is the minimal, substrate-agnostic view of a single analyzable unit
// of code the engine reasons over. The AST/structural substrate (built
// separately) will produce a richer form; this shape is the contract the
// foundation proves out and the stub engine consumes.
//
// WHY a flat statement rather than an AST node: the foundation must be buildable
// and testable before the AST substrate exists. A statement carries just enough
// — the assigned variable, the calls it makes, and the variables it reads — for
// a same-block heuristic to demonstrate the source→sink→sanitizer contract. When
// the substrate lands, StructuralEngine (its future home) will implement the
// same TaintEngine interface over real def-use edges, and this stub is deleted.
type Statement struct {
	Line int
	// Assigns is the variable this statement writes, or "" if none.
	Assigns string
	// Conditional marks a statement that may not run: it sits inside an if,
	// loop or exception branch. Its assignment is a WEAK update -- the variable
	// afterwards holds either its old value or the new one -- so reassigning a
	// tainted variable from clean data there does not make it clean. Set by the
	// extractors that know block structure (Python); false means "always runs",
	// which is how every statement was treated before.
	Conditional bool
	// Calls are the normalized call chains invoked in this statement, in source
	// order (e.g. ["os.getenv", "shlex.quote"]).
	Calls []string
	// Reads are the variable names this statement references.
	Reads []string
	// Chains are the dotted attribute/identifier chains read in this statement
	// (e.g. "request.args", "req.query"), populated by a richer substrate so the
	// engine can match source ATTRIBUTES (not just source calls). The stub
	// heuristicEngine ignores it and matches sources via Calls only.
	Chains []string
	// SinkArgs, when populated by a richer substrate, records per-sink-call
	// argument shape so an argument-aware engine can suppress safe usages
	// (a parameterized cursor.execute, a subprocess.run without shell=True). It
	// is keyed by the normalized sink call. The stub heuristicEngine ignores it;
	// only the StructuralEngine consults it. Absent (nil) means "unknown", which
	// the StructuralEngine treats conservatively (the call is dangerous).
	SinkArgs map[string]SinkArgInfo
	// Returns are the variable names this statement returns (a `return x` or
	// `return a, b`). Populated by the substrate so the interprocedural summary
	// pass can decide whether a parameter flows to a function's return value.
	// Empty for non-return statements. The intraprocedural engine ignores it.
	Returns []string
	// IsReturn marks a return statement, including one that returns a
	// constant or nothing (whose Returns is empty). The summary pass needs
	// every return to decide that a function is a getter of a source.
	IsReturn bool
	// FieldBinding marks an assignment that binds part of the value, not the
	// value: a name destructured from it (`const { a } = x`). Taint flows as
	// for any assignment; the bound name is never the whole object.
	FieldBinding bool
	// OpensObject marks the binding of a request parameter declared as an
	// object, whose keys the client chooses.
	OpensObject bool
	// Adds marks an assignment that only adds to what its target holds, as a
	// loop that copies every key does: a whole value added makes the target
	// whole. Such a statement is Conditional too.
	Adds bool
	// Returned is the code view of what a return statement returns, or "" when the
	// substrate does not carry it.
	Returned string
	// ReturnsArgv says that a Python return gives back a list that is written out there and
	// starts with a program that is a literal and no shell: ["tool", x].
	ReturnsArgv bool
	// Expr is the code view (string literals blanked) of the expression this
	// statement assigns to Assigns, or "" when the substrate does not carry it.
	// The StructuralEngine scans it like a sink argument: a sanitizer wrapping
	// the source on the binding's own line (`n = int(request.args.get('n'))`)
	// clears its classes on the assignee. Empty means "unknown", which keeps
	// the conservative behaviour (the assignee is tainted with nothing cleared).
	Expr string
	// Text is the same for an extractor that carries no Expr (Go), and only of an
	// expression with a call.
	Text string
	// FixedHost says that the assigned value holds the text of an address up to its path.
	FixedHost bool
	// Beside are the variables whose own text goes into the assigned value, outside
	// every call that does not hand its argument on: `o.tool() + to` lists to,
	// `o.find(to)` doesn't. Set by an extractor that carries no Expr; nil when unknown.
	Beside []string
	// SQLVars are the variables the statement combines with a string literal
	// that reads as SQL text -- concatenated, interpolated, formatted:
	// `q = "SELECT * FROM t WHERE id = " + id` lists id (and q). A variable
	// that only sits beside the SQL, as another argument of the call taking it
	// or as that call's receiver, is not listed.
	SQLVars []string
}

// FirstArg is what the first argument of a call that may take SQL text is.
type FirstArg int

const (
	// FirstArgUnknown is anything not clearly one of the others.
	FirstArgUnknown FirstArg = iota
	// FirstArgSQL is the SQL text.
	FirstArgSQL
	// FirstArgContext is a context.Context.
	FirstArgContext
)

// SinkArgInfo is the argument-shape evidence a substrate extracts at a specific
// sink call site, letting the engine apply the catalog's per-sink argument notes
// (e.g. subprocess shell=True, parameterized cursor.execute). Every field is
// best-effort; a false/empty value means "not observed", never "proven absent".
type SinkArgInfo struct {
	// TaintedArgVars are the tainted variables read specifically as arguments to
	// THIS sink call (as opposed to elsewhere in the statement). When empty the
	// engine falls back to the statement's Reads.
	TaintedArgVars []string
	// Textless are the names passed as they are that hold no text, by their
	// declared type: a number, a date or a UUID (Java, Kotlin, C#, Go).
	Textless map[string]bool
	// InHost are those of them that may stand in the host or the port of a URL,
	// where a number does pick the target of a request.
	InHost map[string]bool
	// AfterMinus are those of them that a minus stands before. A negative number makes
	// it two, which start a comment in SQL.
	AfterMinus map[string]bool
	// ArgCount is the number of positional arguments passed to the call.
	ArgCount int
	// Text is the arguments as they are written, with their literals; empty if there are
	// none, if the extractor doesn't say, or if the call may get more than them.
	Text string
	// FixedServer lists the positional arguments that are an address with the server written
	// in the code, and FixedServerNames those given by name.
	FixedServer      []int
	FixedServerNames []string
	// FixedNames says that the call gets nothing but a hash whose names stand in the code (Ruby).
	FixedNames bool
	// FirstLiteral says that the first argument is nothing but a literal.
	FirstLiteral bool
	// Earlier are the calls of the same function before this one, in the same statement.
	// Each is judged by its own arguments.
	Earlier []SinkArgInfo
	// ShellTrue records that a shell=True / shell:true keyword was passed —
	// the trigger that turns subprocess.*/spawn into a real command-injection
	// sink. For os.system/os.popen (always shell) this is irrelevant.
	ShellTrue bool
	// FirstArgTainted records whether the tainted value flows into the first
	// positional argument. For cursor.execute the SQL string is arg 0; a tainted
	// value only in arg 1 (the params tuple) is the SAFE parameterized form.
	FirstArgTainted bool
	// FirstArg is what the first argument of a call that may take SQL text is.
	FirstArg FirstArg
	// FirstArgSQLVars are the variables the first positional argument
	// combines with SQL literal text: the query is assembled at the call,
	// `st.executeQuery("SELECT ... WHERE id = " + id)` lists id.
	FirstArgSQLVars []string
	// ShellProgram records that the program being executed is itself a shell:
	// `subprocess.run(["sh", "-c", cmd])`, `spawn("bash", ["-c", cmd])`.
	//
	// The arg-vector exemption exists because passing a tainted value as its own
	// argv element means no shell parses it. Naming a shell as the PROGRAM is
	// precisely how that premise fails, and it is the ordinary way a command is
	// run through an argv-taking API — so without this the exemption silenced
	// the classic injection it was never meant to cover.
	ShellProgram bool
	// PlainArguments says that the code names the program, no shell is asked for,
	// and what comes from a variable is in the program's list of arguments, or in
	// one of BesideArguments, which have to be checked for taint.
	PlainArguments  bool
	BesideArguments []string
	// PositionalVars lists, per positional argument slot (index 0 = first
	// positional), the variable identifiers appearing in that slot. It lets the
	// interprocedural summary pass map a caller's argument position to the
	// callee's parameter of the same index. Keyword arguments are excluded (they
	// have no fixed position). Best-effort; empty when unobserved.
	PositionalVars [][]string
	// PositionalArgs lists, per positional argument slot (index-aligned with
	// PositionalVars), the code-view text of that argument (string/comment
	// literals blanked). It lets an engine detect a SOURCE used directly as a sink
	// argument in one statement — sink(source()) — which introduces no tracked
	// variable and so is invisible to variable-based propagation. Keyword arguments
	// are excluded. Best-effort; empty when unobserved.
	PositionalArgs []string
	// ArgTexts is the same for an extractor that carries no PositionalArgs (Go), and
	// only of a call with another in its arguments. What cleans a value there cleans
	// the place it stands in.
	ArgTexts []string
	// KeywordVars maps each keyword argument's name to the variables in its
	// value, and KeywordArgs to the value's code-view text (literals blank):
	// `requests.post(url=target, json=body)` gives url -> [target]. It lets a
	// sink whose value slot can be passed by name (`url=`) be judged on that
	// argument alone. Nil when the call has no keyword arguments.
	KeywordVars map[string][]string
	KeywordArgs map[string]string
	// PromptRoles maps a variable that appears inside a chat/LLM prompt argument to
	// the chat role of the message it lands in ("system", "developer", "user", …).
	// It is populated only for chat-message-shaped LLM calls (an OpenAI/Anthropic
	// messages=[{role,content}] list or a system= parameter) and is empty for every
	// other call. It is the evidence a role-aware consumer uses to tell a
	// trust-inverting system-role injection (untrusted content in the system role)
	// from the recommended pattern (untrusted content confined to the user role).
	// A variable absent from the map has an undetermined role — the caller MUST
	// treat that conservatively (keep the finding), never as safe.
	PromptRoles map[string]string
	// PromptHasStaticSystem is true when the same chat/LLM call carries a system (or
	// developer) message whose content is a static literal with no interpolated
	// variable — the data boundary that makes untrusted content in the user role
	// the recommended, non-injection pattern. It is false when no such message
	// exists or the system content is itself variable/tainted. A user-role flow is
	// only downgraded to safe when this is true.
	PromptHasStaticSystem bool
}

// Unit is a single intraprocedural scope (typically one function body) presented
// to the engine as an ordered statement list. Intraprocedural-first: the engine
// reasons within one Unit and does not follow calls into other units.
type Unit struct {
	FilePath string
	FuncName string
	// Line is the line the function's header starts on; 0 for the module
	// unit, and for an extractor that does not record it (Go, Clojure).
	Line     int
	Language string
	// OwnersSet maps a name of the file to the lines that set an owner on it
	// (filter.tenantId = ...). TAINT-016 is quiet for such a filter.
	OwnersSet map[string][]int
	// ParsesRequestAt holds the lines that parse the request, noted once so
	// that a sink does not search the statements for them. Nil: not noted.
	ParsesRequestAt map[int]bool
	Stmts           []Statement
	// IterationScopes records lexical boundaries in a supplemental JavaScript iteration unit.
	IterationScopes []ScopeEvent
	// Params are the positional parameter names of this function, in declaration
	// order, so the interprocedural summary pass can map a caller's argument
	// position to the parameter the callee reasons over. Empty for the module
	// unit and for functions with no parameters. The intraprocedural engine
	// ignores it.
	Params []string
	// Connections are the parameters declared as a database connection (C#).
	Connections map[string]bool
	// Guards are the branch conditions of this function (`if !strings.HasPrefix(p,
	// base)`), kept apart from Stmts because a condition is evidence of a CHECK,
	// not a data flow: nothing is assigned or sunk by it. The StructuralEngine
	// reads them only to decide whether a partial sanitizer (a canonicalizer such
	// as filepath.Clean) was paired with the check that makes it a sanitizer.
	Guards []Guard
	// HostAllowlists are guards that pin a URL's host to literals and leave
	// when it is anything else (see engine/host_allowlist.go). From Line on,
	// the value Var holds can reach only those hosts, so SSRF is cleared on it.
	HostAllowlists []HostAllowlist
	// AllowlistSelects maps a line to the variable an allowlist select there
	// assigns: a value drawn only from the code's own literals (see
	// engine/allowlist_select.go). That assignment leaves the variable clean.
	AllowlistSelects map[int]string
	// FixedValues are checks against a list of literals that leave when the value
	// is anything else (see engine/fixed_list.go).
	FixedValues []FixedValue
	// Elsewhere says that the file may read from a request, the network or the command
	// line (JavaScript).
	Elsewhere bool
	// Imported are the names that the imports of the file give, with what they stand for, and
	// Rebound those of them that mean something else in this function (see
	// engine/imported_names.go). All functions of a file share Imported.
	Imported map[string]string
	Rebound  map[string]bool
	// OwnNumbers says that the file gives a function that makes a number, such as int,
	// another meaning, or makes characters of numbers. No number counts as one there.
	OwnNumbers bool
	// RubyNumbers says that the methods which make numbers are Ruby's own in the file, and
	// NumberSet where a local is set that only ever is a number, a list of numbers or its
	// text (see engine/ruby_numbers.go). All functions of a file share it.
	RubyNumbers bool
	NumberSet   map[NameAt]bool
	// RailsRequire says that params only ever is the request of Rails in the file, whose
	// require takes a part of it and loads nothing (see engine/rails_require.go).
	RailsRequire bool
	// QuoteImports are the imports proven to bind a shell quoting function or its module.
	// An empty value marks a possible shadow of a known name.
	QuoteImports map[string]string
	// CheckScopes say, for a check in the condition of an if, what it does not
	// cover (see engine/check_scope.go).
	CheckScopes []CheckScope
	// PathChecks are the whole checks of a resolved path (see engine/path_check_python.go).
	PathChecks []PathCheck
}

// PathCheck is a check that Name, a resolved path, is under Folder. It stands on line At
// and holds from line From to line Until. FolderSet is the last line before it that sets
// Folder, where that is a field.
type PathCheck struct {
	Name, Folder    string
	At, From, Until int
	FolderSet       int
}

// ScopeEvent takes effect before the statement at Before.
type ScopeEvent struct {
	Before int
	Kind   ScopeEventKind
	Name   string      // for a declaration
	Offset CheckOffset // position of the guard for a check
}

// ScopeEventKind tells the forward pass how the visible bindings change.
type ScopeEventKind uint8

const (
	// ScopeEnter begins a lexical block.
	ScopeEnter ScopeEventKind = iota
	// ScopeEnterFunction begins an inline callback with captured names.
	ScopeEnterFunction
	// ScopeEnterLoop begins a loop that may run zero times.
	ScopeEnterLoop
	// ScopeLeave ends the innermost scope.
	ScopeLeave
	// ScopeDeclare binds a name in the innermost scope.
	ScopeDeclare
	// ScopeCheck applies the recognized check at this byte offset.
	ScopeCheck
)

// CheckScope is an if on Line whose condition may hold a check. Useless: its branch
// stops nothing. Otherwise it stands in the block of another if, whose header is
// Within, and which goes from line From to line Until.
type CheckScope struct {
	Line        int
	Useless     bool
	From, Until int
	Within      string
	// Inside is the last line of the branch where the check holds only there: one that
	// leaves when the value is inside.
	Inside int
}

// CheckOffset identifies a guard by its byte position, including at the start
// of a file. Its zero value means a producer did not record a position.
type CheckOffset struct{ encoded int }

// CheckAt records the byte position of a guard.
func CheckAt(offset int) CheckOffset { return CheckOffset{encoded: offset + 1} }

// Known reports whether the check has a recorded byte position.
func (o CheckOffset) Known() bool { return o.encoded > 0 }

// FixedValue is one check against a fixed list: after Line, up to and including
// Until, Var is one of the code's own literals.
type FixedValue struct {
	Line, Until int
	Var         string
	Offset      CheckOffset
}

// HostAllowlist is one host-pinning guard: after Line, Var's host is one the
// code names.
type HostAllowlist struct {
	Line   int
	Offset CheckOffset
	// Until is the last line of the block the guard stands in, where it stops
	// counting; 0 when it counts to the end of the function.
	Until int
	Var   string
	// Folder is set for a check that the path Var holds stays in the folder that this
	// variable holds (see engine/folder_check.go). It clears path traversal instead.
	Folder string
	// Parsed is set for a check of a parsed address (see engine/parsed_address.go), which
	// says as much about the text it was parsed from.
	Parsed bool
}

// Guard is one branch condition: the calls it makes and the variables it reads.
type Guard struct {
	Line  int
	Calls []string
	Reads []string
}

// Flow is a reported source-to-sink taint path within a Unit. It is the engine's
// output; a downstream adapter (not part of this foundation) maps a Flow to a
// findings.Finding using Sink.RuleID, Sink.CWE, and the location.
type Flow struct {
	Source     Source
	SourceLine int
	SourceVar  string
	Sink       Sink
	SinkLine   int
	SinkCall   string
	FilePath   string
	FuncName   string
	Language   string
	// Via names the intermediate, locally-defined functions a cross-function
	// (interprocedural) flow passes through, from the caller toward the sink
	// (e.g. ["wrap", "run"]). Empty for a purely intraprocedural flow. It lets a
	// finding explain the summary-composed path. Deterministically ordered.
	Via []string
	// SinkRole records, for a prompt-injection (LLM) sink, the chat role the
	// tainted value lands in: "system"/"developer" (a trust-inverting injection),
	// "user"/other recognized role, or "unknown" when the role could not be
	// determined (dynamic message construction). Empty for every non-LLM sink. It
	// makes the role-based verdict auditable on the emitted finding. A user-role
	// flow behind a static system message is suppressed by the engine and never
	// reaches a Flow, so SinkRole on an emitted prompt-injection flow is "system",
	// "developer", "unknown", or another non-user role that was kept conservatively.
	SinkRole string
	// SQLBuilt records that the value was combined with a string literal that
	// reads as SQL on its way to the sink or at it. It is what a flow from a
	// function parameter, which no source in the file establishes as
	// untrusted, is required to show before it is reported.
	SQLBuilt bool
	// ThroughCall records that the value reached the sink through the result
	// of a call the engine does not model as handing its argument on -- a
	// query (`rows = repo.list(filter)`), a serializer, `split()` -- and
	// still carries the taint of what went in. Conservative within a function;
	// a summary does not carry it to a caller (see summarize).
	ThroughCall bool
	// EnvironmentOnly records that the value reaches a Python program start in env= and
	// nowhere else (engine/py_environment.go).
	EnvironmentOnly bool
	// WholeParsed records that the value written to a mass-assignment sink
	// is an object parsed, in the function reaching the sink, from text the
	// client sent: whole whatever its caller passes (a cookie string). A
	// summary carries it so the caller's argument need not itself be whole.
	WholeParsed bool
	// SourceFile is the file the source is in, when it is not FilePath: an
	// interprocedural flow is reported at its sink, inside the function that
	// reaches it (ADR 0007), and a cross-file one starts in another file.
	SourceFile string
	// Path is the call path of an interprocedural flow, caller first: each
	// step is a call that carried the tainted value one function closer to
	// the sink. Empty for an intraprocedural flow.
	Path []CallStep
	// OtherPaths are the further call paths that reach this same sink. One
	// flow is reported per sink and rule (ADR 0007); each caller that reaches
	// it is a separate injection point, so its path is kept here, not dropped.
	OtherPaths [][]CallStep
	// NonArgvSource is a catalog source other than argv observed reaching this path.
	NonArgvSource SourceKind
}

// CallStep is one call on an interprocedural flow's path: the call at Line
// in File, made from the function Func.
type CallStep struct {
	File string
	Line int
	Func string
}

// Suppression is a flow the engine REFUSED to report, and why.
//
// A tainted value reached a catalog sink and something cleared it: a sanitizer
// in a prior assignment, one wrapping the value at the call, or an argument
// shape that makes the call safe (a parameterized query, an exec with no
// shell). Each is a refutation, each is correct, and each used to be a bare
// `continue` — the flow and the reason for dropping it discarded in the same
// statement.
//
// That is survivable while refinement is a handful of hand-checked cases and
// stops being survivable once it is the architecture, because a sanitizer
// recognizer that clears the WRONG thing produces a result indistinguishable
// from one that had nothing to clear. Both show no finding. nox has shipped
// that defect more than once — an argv exemption that silenced shell sinks in
// five of six cases, a same-statement sanitizer invisible in every language but
// Go — and in each the evidence needed to notice was computed and thrown away.
//
// Reported, never acted on: a Suppression is a record of a decision the engine
// already made, not an input to it.
type Suppression struct {
	// Sink is the catalog sink the value reached, and RuleID the rule it would
	// have been reported under. The rule ID is what makes a suppression
	// attributable to a family in the stage accounting.
	Sink   string
	RuleID string
	// SinkCall is the call as written.
	SinkCall string
	// SinkLine and FilePath locate it.
	SinkLine int
	FilePath string
	// FuncName is the enclosing function, when known.
	FuncName string
	// Language is the source language.
	Language string
	// SourceVar is the tainted variable, empty for an inline source expression.
	SourceVar string
	// Class is the vulnerability class that was cleared. A sanitizer clears one
	// class and not others — shell-quoting makes a value safe to re-parse as
	// shell and leaves it an attacker's URL — so the class is part of the claim.
	Class string
	// Reason states what cleared it, in words.
	Reason string
}

// TaintEngine analyzes one intraprocedural Unit and returns the taint flows that
// reach an un-sanitized sink. Implementations must be deterministic: the same
// Unit must always yield the same Flows in the same order.
//
// This interface is the seam between the foundation and the structural substrate.
// Anything that can turn source code into Units (the AST substrate) can drive any
// TaintEngine, and any propagation strategy can be swapped in behind it.
//
// The name is the deliberate domain term (referenced in docs/design/sast-taint.md
// and by the future structural engine), so the revive stutter check is waived.
//
//nolint:revive // TaintEngine is the named contract, clearer than a bare Engine.
type TaintEngine interface {
	// Analyze returns the taint flows found in unit, sorted deterministically.
	Analyze(unit Unit) []Flow
}

// heuristicEngine is a deliberately simple, clearly-marked placeholder
// implementation of TaintEngine.
//
// TODO(sast-taint): replace with the AST-backed intraprocedural engine once the
// structural substrate exists. This stub does NOT do real dataflow — it does not
// model branches, aliasing, container element taint, field sensitivity, or
// argument-position sensitivity (e.g. subprocess shell=True). It exists to prove
// the catalog + interface shape end-to-end and to give the substrate a passing
// test target to preserve.
//
// Heuristic (same-scope forward propagation):
//  1. Walk statements top to bottom, maintaining a set of tainted variables.
//  2. A statement that calls a source and assigns a variable taints that variable.
//  3. A statement that reads a tainted variable and assigns another propagates
//     taint to the assignee — UNLESS one of its calls is a sanitizer for the
//     class of every sink we might reach, in which case taint is cleared.
//     (The stub clears taint whenever ANY sanitizer call appears; class-precise
//     clearing needs the substrate's sink-class knowledge on the path.)
//  4. A statement that calls a sink while reading a tainted variable emits a Flow.
type heuristicEngine struct {
	cat *Catalog
}

// NewHeuristicEngine returns the placeholder same-scope taint engine backed by
// the given catalog. Passing nil uses the embedded default catalog.
func NewHeuristicEngine(cat *Catalog) TaintEngine {
	if cat == nil {
		cat = MustDefault()
	}
	return &heuristicEngine{cat: cat}
}

// Analyze implements TaintEngine with the documented same-scope heuristic.
//
//nolint:gocritic // Analyze(unit Unit) is the TaintEngine interface signature; the value parameter cannot be a pointer.
func (e *heuristicEngine) Analyze(unit Unit) []Flow {
	// tainted maps a tainted variable to the Source and line that introduced it.
	type origin struct {
		src  Source
		line int
	}
	tainted := make(map[string]origin)
	var flows []Flow

	for i := range unit.Stmts {
		st := unit.Stmts[i]
		// A statement carrying a sanitizer call clears taint on its assignee.
		// WHY conservative (any sanitizer clears): without the substrate we do
		// not know which sink class the value will reach, so we treat any
		// recognized sanitizer as breaking the flow to avoid over-reporting.
		sanitized := false
		for _, call := range st.Calls {
			if len(e.cat.Sanitizers(unit.Language)) == 0 {
				break
			}
			if isAnySanitizer(e.cat, unit.Language, call) {
				sanitized = true
				break
			}
		}

		// Does this statement read a currently-tainted variable?
		var reachedVia *origin
		for _, v := range st.Reads {
			if o, ok := tainted[v]; ok {
				o := o
				reachedVia = &o
				break
			}
		}

		// Sink check: a sink call reached by a tainted read is a flow.
		if reachedVia != nil {
			for _, call := range st.Calls {
				if sink, ok := e.cat.IsSink(unit.Language, call); ok {
					flows = append(flows, Flow{
						Source:     reachedVia.src,
						SourceLine: reachedVia.line,
						Sink:       sink,
						SinkLine:   st.Line,
						SinkCall:   call,
						FilePath:   unit.FilePath,
						FuncName:   unit.FuncName,
						Language:   unit.Language,
					})
				}
			}
		}

		// Propagation into the assignee.
		if st.Assigns == "" {
			continue
		}
		switch {
		case sanitized:
			delete(tainted, st.Assigns)
		case sourceAssigned(e.cat, unit.Language, &st):
			src, _ := firstSource(e.cat, unit.Language, st.Calls)
			tainted[st.Assigns] = origin{src: src, line: st.Line}
		case reachedVia != nil:
			tainted[st.Assigns] = *reachedVia
		}
	}

	sortFlows(flows)
	return flows
}

// isAnySanitizer reports whether call neutralizes at least one vuln class.
func isAnySanitizer(cat *Catalog, lang, call string) bool {
	for _, s := range cat.Sanitizers(lang) {
		if s.Call == call && len(s.Neutralizes) > 0 {
			return true
		}
	}
	return false
}

// sourceAssigned reports whether st assigns from a source call.
func sourceAssigned(cat *Catalog, lang string, st *Statement) bool {
	_, ok := firstSource(cat, lang, st.Calls)
	return ok
}

// firstSource returns the first call in calls that is a known source.
func firstSource(cat *Catalog, lang string, calls []string) (Source, bool) {
	for _, call := range calls {
		if s, ok := cat.Source(lang, call); ok {
			return s, true
		}
	}
	return Source{}, false
}

// sortFlows orders flows deterministically by sink line, then source line, then
// sink call, so repeated runs over the same Unit produce identical output.
func sortFlows(flows []Flow) {
	sort.SliceStable(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if a.SinkLine != b.SinkLine {
			return a.SinkLine < b.SinkLine
		}
		if a.SourceLine != b.SourceLine {
			return a.SourceLine < b.SourceLine
		}
		return a.SinkCall < b.SinkCall
	})
}
