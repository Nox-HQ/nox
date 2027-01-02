package engine

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// ExtractUnits parses source content into taint.Units ready for a TaintEngine.
// It is the substrate the design doc calls for: it turns files into function-
// scoped, ordered statement lists, consulting only lexctx (never the catalog).
// filePath and language are attached to every Unit so findings can be located.
func ExtractUnits(filePath string, lang lexctx.Lang, content []byte) (units []taint.Unit) {
	// Extraction is a heuristic recognizer over arbitrary source. A defect in
	// it must cost this file's flows, never the scan: a panic here ran on an
	// analyzer goroutine and took every other finding down with it (found on
	// WordPress, where a PHP line's code and raw views had drifted apart).
	defer func() {
		if r := recover(); r != nil {
			units = nil
			extractPanics.mu.Lock()
			extractPanics.paths = append(extractPanics.paths, filePath)
			extractPanics.mu.Unlock()
		}
	}()
	drafts := extractUnitsFn(filePath, lang, content)
	// A sink is named in the catalog by its qualified path, and the recognizers
	// record a call exactly as written — so `from os import system; system(x)`
	// matched nothing. Expanding through the file's imports is what lets an
	// ordinary import idiom be recognised. Additions only; see imports.go.
	aliases := importAliases(lang, content)
	applyImportAliases(drafts, aliases)
	if lang == lexctx.LangPython {
		// Mass assignment through **mapping: see mass_assignment.go.
		applyKwargsSplats(drafts)
	}
	if lang == lexctx.LangPython {
		// XXE: see xxe_python.go.
		applyXXEParsers(drafts, pythonXXEParsers(content))
	}
	if lang == lexctx.LangJavaScript {
		// Loops that copy every key: see mass_assignment_copies.go.
		jsCopyLoops(drafts, content)
	}
	if lang == lexctx.LangJava {
		// Bean copies named by their import: see mass_assignment.go.
		applyJavaBeanCopies(drafts, content)
		// Spring MVC "redirect:" view names: see redirect_java.go.
		applySpringRedirectViews(drafts, content)
	}
	if lang == lexctx.LangJavaScript {
		// XXE through libxmljs's noent option: see xxe_libxmljs.go.
		applyLibxmljsNoent(drafts, content)
	}
	if lang == lexctx.LangPython {
		// Trust boundary: see trust_boundary_python.go.
		applySessionStores(drafts, content)
		// Reflected XSS through a route's return: see xss_python.go.
		applyFlaskReturns(drafts, content)
	}
	// NoSQL injection: calls on a Mongo handle. See nosql.go.
	applyMongoCollections(drafts, lang, content)
	// Database filters the client shapes. See caller_filter.go.
	owners := applyCallerFilters(drafts, lang, content)
	applyFirstArg(drafts, lang, content)
	applyPlainArguments(drafts, lang, content)
	applyDapperTexts(drafts, lang, content)
	units = make([]taint.Unit, 0, len(drafts))
	baseUnits := 0
	for i := range drafts {
		d := drafts[i]
		// A named function with no statements is still kept: the interprocedural
		// pass needs its (possibly empty) summary and parameter list so a call to
		// it resolves as a known local callee rather than an unknown one. The
		// module unit (funcName "") with no statements carries nothing, so it is
		// dropped to avoid an empty analyzable scope.
		if len(d.stmts) == 0 && d.funcName == "" {
			continue
		}
		if d.iterationScopes == nil {
			baseUnits++
		}
		stmts := make([]taint.Statement, 0, len(d.stmts))
		for j := range d.stmts {
			stmts = append(stmts, toStatement(&d.stmts[j]))
		}
		var guards []taint.Guard
		for j := range d.guards {
			g := &d.guards[j]
			guards = append(guards, taint.Guard{
				Line:  g.line,
				Calls: append([]string(nil), g.calls...),
				Reads: append([]string(nil), g.reads...),
			})
		}
		units = append(units, taint.Unit{
			FilePath:        filePath,
			FuncName:        d.funcName,
			Line:            d.headerLine,
			OwnersSet:       owners,
			ParsesRequestAt: parsedRequestLines(stmts),
			Language:        lang.String(),
			Stmts:           stmts,
			IterationScopes: d.iterationScopes,
			HostAllowlists:  d.folderGuards,
			Params:          append([]string(nil), d.params...),
			Connections:     d.connections,
			Guards:          guards,
		})
	}
	hosts := append(hostAllowlistsFor(lang, content), folderChecks(lang, content)...)
	attachHostAllowlists(units[:baseUnits], hosts)
	if lang == lexctx.LangCSharp {
		dropUnprovenFolders(lang, units, content)
	}
	attachAllowlistSelects(units, allowlistSelects(content))
	fixed := fixedListChecks(lang, content)
	attachFixedLists(units[:baseUnits], fixed)
	attachJSIterationChecks(units[baseUnits:], hosts, fixed)
	attachCheckScopes(units, checkScopesFor(lang, content))
	if lang == lexctx.LangPython {
		attachPathChecks(units, pyPathChecks(content))
	}
	if lang == lexctx.LangJavaScript {
		elsewhere := readsElsewhere(lang, content)
		for i := range units {
			units[i].Elsewhere = elsewhere
		}
	}
	attachImported(units, lang, content)
	quotes := withUnproven(lang, quoteImports(filePath, lang, content, aliases), aliases)
	for i := range units {
		units[i].QuoteImports = quotes
	}
	return units
}

func copyKeywordVars(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func copyKeywordArgs(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// toStatement converts an internal stmtDraft into the foundation's
// taint.Statement, copying the argument-shape evidence into taint.SinkArgInfo.
func toStatement(d *stmtDraft) taint.Statement {
	st := taint.Statement{
		Line:         d.line,
		Assigns:      d.assigns,
		Conditional:  d.conditional,
		Calls:        append([]string(nil), d.calls...),
		Reads:        append([]string(nil), d.reads...),
		Chains:       append([]string(nil), d.chains...),
		Returns:      append([]string(nil), d.returns...),
		IsReturn:     d.isReturn,
		ReturnsArgv:  d.returnsArgv,
		FieldBinding: d.fieldBinding,
		Adds:         d.adds,
		OpensObject:  d.opensObject,
		Expr:         d.expr,
		Beside:       append([]string(nil), d.beside...),
		Text:         d.text,
		FixedHost:    d.fixedHost,
		SQLVars:      append([]string(nil), d.sqlVars...),
	}
	if len(d.sinkArgs) > 0 {
		st.SinkArgs = make(map[string]taint.SinkArgInfo, len(d.sinkArgs))
		for call, a := range d.sinkArgs {
			st.SinkArgs[call] = toArgInfo(&a)

		}
	}
	if d.isReturn || len(d.returns) > 0 {
		st.Returned = d.value
	}
	return st
}

// toArgInfo is what the engine sees of a call's arguments, and of those before it.
func toArgInfo(a *sinkArgDraft) taint.SinkArgInfo {
	info := taint.SinkArgInfo{
		TaintedArgVars:        append([]string(nil), a.taintedArgVars...),
		Textless:              a.textless,
		InHost:                a.inHost,
		AfterMinus:            a.afterMinus,
		ArgCount:              a.argCount,
		ShellTrue:             a.shellTrue,
		FirstArgTainted:       a.firstArgTainted,
		FirstArg:              a.first,
		FirstArgSQLVars:       append([]string(nil), a.firstArgSQLVars...),
		ShellProgram:          a.shellProgram,
		PositionalVars:        copyPositional(a.positionalVars),
		PositionalArgs:        append([]string(nil), a.positionalArgs...),
		ArgTexts:              a.argTexts,
		FixedServer:           a.fixedServer,
		FixedServerNames:      a.fixedServerNames,
		FixedNames:            a.fixedNames,
		PlainArguments:        a.plainArguments,
		BesideArguments:       a.besideArguments,
		KeywordVars:           copyKeywordVars(a.keywordVars),
		KeywordArgs:           copyKeywordArgs(a.keywordArgs),
		PromptRoles:           copyRoles(a.promptRoles),
		PromptHasStaticSystem: a.promptStaticSystem,
	}
	if a.alone {
		info.Text = a.argsRaw
	}
	if code, raw, ok := firstArgViews(a.argsCode, a.argsRaw); ok {
		info.FirstLiteral = strings.TrimSpace(code) == "" && strings.TrimSpace(raw) != ""
	}
	for i := range a.earlier {
		info.Earlier = append(info.Earlier, toArgInfo(&a.earlier[i]))
	}
	return info
}

// copyPositional deep-copies a per-slot positional-variable list so the
// foundation's SinkArgInfo never aliases the extractor's internal slices.
func copyPositional(src [][]string) [][]string {
	if len(src) == 0 {
		return nil
	}
	out := make([][]string, len(src))
	for i := range src {
		out[i] = append([]string(nil), src[i]...)
	}
	return out
}

// copyRoles copies the prompt-role map so the foundation's SinkArgInfo never
// aliases the extractor's internal map. nil stays nil (no role structure).
func copyRoles(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// StructuralEngine is the real intraprocedural taint engine. It replaces the
// heuristic stub with class-precise sanitization and argument-aware sink gating,
// while staying deterministic, offline, and pure-Go.
//
// WHAT IT DOES (and only this):
//   - Forward, straight-line dataflow within one Unit (one function body or the
//     module top level). A variable is tainted when assigned from a catalog
//     SOURCE, from another tainted variable, or from an expression that reads a
//     tainted variable (string concat/format all count — any read propagates).
//   - Taint clears for a variable when it is assigned through a catalog SANITIZER
//     whose Neutralizes set covers the vuln class of the sink it would reach.
//     Clearing is tracked PER VULN CLASS: a value html.escaped (XSS-safe) is
//     still command-injection-tainted, so os.system(escaped) still fires.
//   - A tainted variable reaching a catalog SINK argument emits a Flow — unless
//     the sink's argument shape makes it safe: a parameterized cursor.execute
//     (tainted value only in the params tuple, not the SQL string) and a
//     subprocess.run/spawn without shell=True and a string command do not fire.
//
// LIMITS (honest, and exactly the taint-analysis plugin's territory):
//   - Intraprocedural only: no cross-function or cross-file flow. A source in one
//     function and a sink in another are never joined.
//   - Straight-line + simple reassignment: no control-flow graph, no branch
//     merging, no loops modeling, no alias analysis, no container-element or
//     field sensitivity. A taint that only exists on one branch is treated as
//     always present (conservative — may over-report), and a taint laundered
//     through an untracked structure (a dict, an object attribute) is lost
//     (may under-report).
//   - Best-effort call-name normalization via dotted-suffix matching against the
//     catalog: framework prefixes and simple import aliases resolve, but a value
//     renamed through an unrecognized wrapper is missed.
type StructuralEngine struct {
	cat *taint.Catalog
	// bound are the names of catalog functions that the function at hand uses for a value of
	// its own (see function_names.go).
	bound map[string]bool
	// imported are the names of the file's imports, rebound those that mean something else
	// in the function at hand (see imported_names.go).
	imported     map[string]string
	rebound      map[string]bool
	quoteImports map[string]string
	// ownNumbers: see taint.Unit.OwnNumbers.
	ownNumbers bool
	// railsRequire: see taint.Unit.RailsRequire.
	railsRequire bool
	// rubyNumbers: see taint.Unit.RubyNumbers.
	rubyNumbers bool

	// Skip names the sinks that are not asked about. One that was only left out of the
	// result could have stood for another on its line.
	Skip func(*taint.Sink) bool

	// TrackCommandLinePaths collects other catalog sources that reach a path.
	TrackCommandLinePaths bool
}

// NewStructuralEngine returns the engine backed by cat, or the embedded default
// catalog when cat is nil.
func NewStructuralEngine(cat *taint.Catalog) *StructuralEngine {
	if cat == nil {
		cat = taint.MustDefault()
	}
	return &StructuralEngine{cat: cat}
}

// taintInfo is a variable's taint state during a forward pass: the originating
// source, the line it entered at, the set of vuln classes it has been SANITIZED
// (cleared) for, and the chain of local functions its taint has flowed through
// (via) for interprocedural provenance. A class in cleared means the variable is
// safe for that class only.
type taintInfo struct {
	src           taint.Source
	srcLine       int
	nonArgvSource taint.SourceKind
	// param is the parameter that went into a value named after argv.
	param *taint.Source
	// srcFile is the file srcLine is in when the source was read in another
	// file (a getter resolved across files, ADR 0007); empty means this unit's.
	srcFile string
	// logText is a second source whose text also goes into the value when
	// the primary source is exempt from log findings.
	logText *flowOrigin
	cleared map[taint.VulnClass]bool
	// checkedAt is, for a class cleared by a check that follows a canonicalizer,
	// the line of that check.
	checkedAt map[taint.VulnClass][]lineSpan
	// via is the nearest-caller-first chain of local helper functions whose
	// summaries carried this taint (empty for a directly-assigned source). It
	// feeds Flow.Via so a cross-function finding can name the path.
	via []string
	// sqlBuilt: the value was combined with SQL text by an assignment it
	// passed through (taint.Statement.SQLVars). See taint.Flow.SQLBuilt.
	sqlBuilt bool
	// throughCall: see taint.Flow.ThroughCall.
	throughCall bool
	// whole: the value is the whole request object, every field the client
	// sent (mass_assignment.go).
	whole bool
	// parsed: whole because it was parsed here from a string the client
	// sent (parsesWhole), not because of what the caller passed.
	parsed bool
	// open: an object whose keys the client chose, usable as a database
	// filter (opensAsFilter in caller_filter.go).
	open bool
}

type flowOrigin struct {
	src  taint.Source
	line int
	file string
	via  []string
}

// addLogText keeps one source that can reach the log as its own text.
func (ti *taintInfo) addLogText(other taintInfo, line int) {
	class := taint.VulnLogInjection
	if ti.clears(class, line) {
		ti.logText = nil
	} else if !ti.src.Excludes(class) || ti.logText != nil {
		return
	}
	if other.clears(class, line) {
		return
	}
	if other.logText != nil {
		ti.logText = other.logText
	} else if !other.src.Excludes(class) {
		ti.logText = &flowOrigin{other.src, other.srcLine, other.srcFile, other.via}
	}
}

// fromGetter records a call whose result is a source read in the callee.
func (ti taintInfo) fromGetter(name string) taintInfo {
	ti = cloneTaintInfo(ti)
	ti.via = append([]string{name}, ti.via...)
	if ti.logText != nil {
		origin := *ti.logText
		origin.via = append([]string{name}, origin.via...)
		ti.logText = &origin
	}
	return ti
}

// passResult is the output of a forward pass: the flows found, the final taint
// state (for summary observation), and the variables returned by the unit.
type passResult struct {
	flows []taint.Flow
	// chains holds, at the index of a flow that starts at a parameter and goes
	// through calls, how it gets to its sink; see sinkWay.
	chains []*sinkWay
	// suppressed are the flows the pass refused to report, with the reason.
	// They are the refutations this engine performs and used to discard — see
	// taint.Suppression.
	suppressed []taint.Suppression
	state      map[string]taintInfo
	returned   []string
	// returnedAs is the state each entry of returned had at its return; the zero
	// value if it carried no taint there.
	returnedAs []taintInfo
	// returnedClean are the classes that calls in the return itself clear the entry of.
	returnedClean []map[taint.VulnClass]bool
	// returnedParsed are the returned variables a return statement parses
	// into an object (`return mapper.readValue(v, T.class)`): see parsesWhole.
	returnedParsed map[string]bool
}

// Analyze implements taint.TaintEngine: intraprocedural, straight-line dataflow
// over one Unit. It is unchanged in behavior — it runs the shared forward pass
// with NO interprocedural summary resolution, so a call to another function is
// just an ordinary call (its sink/source/sanitizer nature is judged by the
// catalog only, never by a summary). See the StructuralEngine doc for semantics
// and limits; cross-function flow is AnalyzeFile's job.
//
//nolint:gocritic // Analyze(unit taint.Unit) is the TaintEngine interface signature; the value parameter cannot be a pointer.
func (e *StructuralEngine) Analyze(unit taint.Unit) []taint.Flow {
	flows, _ := e.AnalyzeWithSuppressions(unit)
	return flows
}

// AnalyzeWithSuppressions is Analyze plus the flows it refused to report.
//
// A separate method rather than a wider Analyze, because Analyze is the
// TaintEngine interface and every implementation would have to grow a return
// value most of them have nothing to put in. A caller that wants the
// refutations asks for them.
//
// The suppressions are what the engine established and used to discard. See
// taint.Suppression for why that matters more here than anywhere else in nox:
// a sanitizer recognizer that clears the wrong thing produces a result
// identical to one that had nothing to clear.
//
//nolint:gocritic // mirrors the Analyze signature, which the interface fixes.
func (e *StructuralEngine) AnalyzeWithSuppressions(unit taint.Unit) ([]taint.Flow, []taint.Suppression) {
	unit = e.withPropertySanitizers([]taint.Unit{unit})[0]
	res := e.forwardPass(unit.Language, &unit, nil, nil)
	sortFlows(res.flows)
	sortSuppressions(res.suppressed)
	return res.flows, res.suppressed
}

// sortSuppressions orders them deterministically. They reach the artifact
// through the stage accounting, and findings.json is byte-identical across runs
// by contract.
func sortSuppressions(ss []taint.Suppression) {
	sort.Slice(ss, func(i, j int) bool {
		a, b := ss[i], ss[j]
		if a.FilePath != b.FilePath {
			return a.FilePath < b.FilePath
		}
		if a.SinkLine != b.SinkLine {
			return a.SinkLine < b.SinkLine
		}
		if a.SinkCall != b.SinkCall {
			return a.SinkCall < b.SinkCall
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		return a.SourceVar < b.SourceVar
	})
}

// stmtFlowKey identifies a flow within ONE statement: the rule it violates and
// the value that reaches it. Two catalog sinks that resolve for the same
// written call (an alias and its qualified form) share a key and are one flow.
type stmtFlowKey struct {
	ruleID     string
	sourceLine int
	sourceVar  string
}

// forwardPass is the single, shared forward-propagation core used by BOTH the
// intraprocedural Analyze and the interprocedural AnalyzeFile/summarize. Keeping
// one implementation guarantees summary semantics never diverge from
// intraprocedural semantics.
//
// Parameters:
//   - seed: an optional initial taint state (used by summarize to mark a
//     parameter tainted). nil starts clean.
//   - summaries: when non-nil, calls to locally-defined functions apply their
//     summaries — a summarized sink emits a cross-function Flow and a summarized
//     tainted return propagates. When nil, no interprocedural resolution happens
//     (pure intraprocedural behavior). Summary application reads precomputed
//     summaries only (never re-enters a body), so recursion is handled by the
//     bounded summary fixpoint in computeSummaries, not here.
func (e *StructuralEngine) forwardPass(
	lang string,
	unit *taint.Unit,
	seed map[string]taintInfo,
	summaries map[string]*funcSummary,
) passResult {
	e = e.within(lang, unit)
	tainted := map[string]taintInfo{}
	for k, v := range seed {
		tainted[k] = cloneTaintInfo(v)
	}
	var flows []taint.Flow
	var returnedClean []map[taint.VulnClass]bool
	var chains []*sinkWay
	var suppressed []taint.Suppression
	var returned []string
	var returnedAs []taintInfo
	var returnedParsed map[string]bool
	checked, paths := e.checkedValues(lang, unit), pathChecksOf(unit)
	hosts := make([]hostNow, len(unit.HostAllowlists))
	fixed := make([]fixedNow, len(unit.FixedValues))
	scope := e.scopeOf(unit)

	for i := range unit.Stmts {
		st := &unit.Stmts[i]

		if scope == nil {
			applyFixedValues(unit, fixed, st.Line, tainted)
			applyHostAllowlists(unit, hosts, st.Line, tainted)
		} else {
			scope.before(i, unit, tainted)
		}

		inlineCleared, everCleared := e.inlineSanitized(lang, st)

		// 1) Catalog sink check: for each call that resolves to a catalog sink,
		//    decide whether a tainted, class-un-sanitized value reaches it in a
		//    dangerous position.
		//
		// One flow per (rule, source) per statement. Import resolution records a
		// call's qualified form ALONGSIDE the form as written (imports.go), and
		// for the languages whose catalog enumerates aliases next to the
		// qualified name (`shell/sh` beside `clojure.java.shell/sh`) both entries
		// resolve for the one call the author wrote. That is one sink reached by
		// one value: reporting it twice, once per spelling, doubles the finding.
		// The first spelling in st.Calls -- the one as written -- names the flow.
		emitted := map[stmtFlowKey]int{}
		for _, call := range callsOf(st, st.Calls) {
			rawCall, info, hasInfo := call.name, call.args, call.known
			sink, ok := e.resolveSink(lang, rawCall)
			if !ok || takesPart(lang, rawCall, &sink, e.railsRequire) || e.Skip != nil && e.Skip(&sink) {
				continue
			}

			// F1: a catalog source used DIRECTLY as an argument of this sink in the
			// same statement — sink(source()) — binds no variable, so ordinary
			// variable propagation never sees it and no prior assignment ever tainted
			// anything. Detect such inline sources per positional slot and fold each
			// into the sink's argument shape as a synthetic tainted operand, so the
			// gating and class-precise sanitizer clearing below apply uniformly (a
			// wrapped source like os.system(shlex.quote(source())) stays suppressed).
			info = atItsPlace(lang, &sink, info)
			inline := e.inlineSourceOperands(lang, info, st.Line, summaries)
			if len(inline) > 0 {
				info = withInlineOperands(info, inline)
				hasInfo = true
			}

			// In Kotlin only the requests to an address need it, the calls it shares with Java.
			if hasInfo && (lang == "python" || lang == "java" || lang == "kotlin" && sink.VulnClass == taint.VulnSSRF ||
				rubyText(lang, &sink, info)) {
				info = firstArgTaintFromState(info, tainted, inline)
			}
			if info.FirstArgTainted && strings.HasPrefix(sink.Call, "subprocess.") && getsArgv(info, summaries) {
				info.FirstArgTainted = false // a list, as if it stood in the call
			}
			if plainArguments(lang, &sink, info, tainted) {
				continue // no shell reads what the named program gets
			}
			if sink.VulnClass == taint.VulnSSRF && slices.Contains(info.FixedServer, 0) {
				info.FirstArgTainted = false // for the clients whose first argument is the address
			}

			// An HTTP client call is server-side request forgery when the URL
			// is tainted. Any argument used to count, so `requests.get(url,
			// headers=auth)` with an API key from the environment in a header
			// was reported as SSRF -- on llama_index, crewAI and others, and
			// more often once summaries carried a getter's source to its
			// callers. Decided on the taint state, like firstArgTaintFromState.
			valueSlot, slotted := sinkValueSlot[sink.Call]
			valueSlots := []int{valueSlot}
			if lang == "csharp" && slotted {
				if ofExtensions.MatchString(rawCall) {
					valueSlot++ // behind the client
					valueSlots[0] = valueSlot
				}
				// Where the value stands by its name, and where it would without one.
				valueSlot, slotted = csharpValueSlot(sink.VulnClass, info, valueSlot)
				valueSlots = append(valueSlots, valueSlot)
				if sink.Call == "DbConnection.Query" && typeFirst(info) {
					valueSlots = append(valueSlots, 1) // as well: the first may be a text called sqlByType
				}
			}
			// The value slot passed by name (`requests.post(url=…)`) is judged
			// on that argument alone. With every argument a keyword there is no
			// positional slot, and the call fell back to "any argument", so a
			// fixed url= beside a tainted json= body was SSRF.
			kwVars, byKeyword := keywordValue(&sink, info, hasInfo)
			if byKeyword {
				slotted = false
				if kwVars == nil {
					continue // the named URL is a literal or holds no tainted value
				}
			}
			slotted = slotted && hasInfo && len(info.PositionalVars) > 0
			if hasInfo {
				if slots := sqlTextSlots(lang, sink.Call, info); slots != nil {
					// The slots decide alone: the first argument may be a context.
					valueSlots, slotted = slots, true
					info.FirstArgTainted = true
				}
			}
			if inFixedServer(&sink, info, valueSlots, slotted) || slotted && !slotTaintedInState(info, valueSlots, tainted, inline) {
				continue
			}

			// Unknown shape (no SinkArgInfo at all) is dangerous — we never suppress
			// on missing evidence.
			if hasInfo && !e.sinkArgShapeDangerous(&sink, info) {
				// Argument shape makes this call safe: a parameterized query, an
				// exec form that spawns no shell.
				//
				// Deliberately NOT recorded as a refutation, and the distinction
				// is worth the paragraph. The two sites below observe a
				// SANITIZER acting on the VALUE — a neutralising operation ran,
				// which is positive evidence about the value wherever it goes
				// next. This one observes only that THIS CALL is not the
				// dangerous form. The value is untouched and just as tainted.
				//
				// Filing it as a refutation conflates "this call is safe" with
				// "this value is safe", and refutation-hard's h2_dynamic_dispatch
				// is what that costs: an argv `exec.Command("echo", s)` at one
				// line, an `sh -c` at another, and the choice made by data the
				// engine cannot follow. Refuting the first reads as resolving
				// the file. TestNoUnearnedNegativeOnTheHardCorpus caught exactly
				// that, which is what it is for.
				continue
			}

			if bindsHash(lang, &sink, info) {
				continue
			}

			if lang == "python" && sink.Call == "wfile.write" && answersJSON(unit, info) {
				continue
			}

			argVars := info.TaintedArgVars
			if len(argVars) == 0 {
				argVars = st.Reads
				if fixedQuery(lang, &sink, info) || rubyText(lang, &sink, info) {
					argVars = nil
				} else if given, ok := givenToURI(&sink, st, rawCall); ok {
					argVars = given
				} else if sink.VulnClass != taint.VulnCommandInjection { // popen("sh") gets its input by what it returns
					argVars = namedIn(rawCall, info.Text, st.Reads)
				}
			}
			if slotted {
				// The finding names what reached the dangerous argument, not
				// whatever else the call was passed: the URL, not an API key
				// in its headers.
				argVars = slotVars(info, valueSlots, inline)
			}
			if byKeyword {
				argVars = kwVars
			}
			argVars = environmentLast(lang, &sink, info, argVars)
			if e.TrackCommandLinePaths && sink.RuleID == "TAINT-004" && len(seed) > 0 {
				// A path of argv and a parameter counts for the parameter, too: a caller
				// may hand a request to it.
				argVars = slices.Clone(argVars)
				slices.SortStableFunc(argVars, func(a, b string) int {
					return cmp.Compare(parameterRank(tainted[a]), parameterRank(tainted[b]))
				})
			}
			var argText *besideView
			for _, v := range argVars {
				if info.Textless[v] && !numberMatters(sink.VulnClass, info, v) {
					continue // a number, a date or a UUID
				}
				if op, isInline := inline[v]; onlyBesidePath(&sink, info, v) || isInline && optionBesidePath(&sink, info, op.slot) {
					continue // the name offered for a download, its type
				}
				ti, isTainted := tainted[v]
				sourceVar := v
				if !isTainted {
					if op, isInline := inline[v]; isInline {
						ti, isTainted = op.info, true
						sourceVar = "" // an inline source expression has no variable name
					}
				}
				if !isTainted {
					continue
				}
				if from := ti.logText; from != nil && sink.VulnClass == taint.VulnLogInjection {
					if argText == nil {
						argText = newBesideView(lang, &taint.Statement{Expr: strings.Join(info.PositionalArgs, ",")})
					}
					if sourceVar == "" || argText.holds(v) {
						ti.src, ti.srcLine, ti.srcFile, ti.via = from.src, from.line, from.file, from.via
						ti.throughCall = false
					}
				}
				if e.ownEnvironment(unit, &sink, info, v, ti.src) {
					continue // the environment of a program
				}
				if boundInObject(st.Calls, &sink, info, v) {
					continue // a value beside the text of a query
				}
				if ti.clearsSink(&sink, st.Line) || ti.src.Excludes(sink.VulnClass) {
					// Sanitized for this exact class by a prior assignment, or a
					// class this source's value cannot reach at all.
					suppressed = append(suppressed, suppression(lang, unit, st, &sink, rawCall, sourceVar,
						"a sanitizer cleared this value for "+string(sink.VulnClass)+
							", or the source cannot reach that class"))
					continue
				}
				if sink.VulnClass == taint.VulnMassAssignment && !massAssignmentReaches(lang, &sink, rawCall, info, v, ti) {
					continue // a field of the request, or the record written to
				}
				if sink.VulnClass == taint.VulnCallerFilter && !callerFilterReaches(unit, info, v, ti) {
					continue // a value under a key the code names, or nothing the client shaped
				}
				if sink.VulnClass == taint.VulnNoSQLInjection && !nosqlReaches(lang, unit, info, v, ti) {
					continue // a string, or a slot other than the filter
				}
				if e.clearedInCall(lang, &sink, info, valueSlots, slotted, v, call.cleaned(inlineCleared, everCleared, v, sink.VulnClass)) {
					suppressed = append(suppressed, suppression(lang, unit, st, &sink, rawCall, sourceVar,
						"a sanitizer wrapping the value at the call cleared it for "+
							string(sink.VulnClass)))
					continue
				}
				if e.harmlessInCall(lang, info, sourceVar, sink.VulnClass, summaries) {
					suppressed = append(suppressed, suppression(lang, unit, st, &sink, rawCall, sourceVar,
						"the value goes into the call only as a number, or as a list whose items are all quoted"))
					continue
				}
				if helperClears(info, v, sink.VulnClass, summaries) {
					suppressed = append(suppressed, suppression(lang, unit, st, &sink, rawCall, sourceVar,
						"a local function the value is passed through at the call cleared it for "+
							string(sink.VulnClass)))
					continue
				}
				// Role-aware gating for LLM prompt sinks: reaching an LLM is necessary
				// but not sufficient. Determine the chat role the tainted value lands
				// in; suppress ONLY the recommended pattern (user role behind a static
				// system message), keep every system/developer/unknown placement. See
				// promptSinkRole / taint.SuppressPromptRole.
				sinkRole := ""
				if sink.VulnClass == taint.VulnPromptInjection {
					sinkRole = promptSinkRole(info, v)
					if taint.SuppressPromptRole(sinkRole, info.PromptHasStaticSystem) {
						continue // untrusted content confined to the user role (safe pattern)
					}
				}
				var nonArgv taint.SourceKind
				if e.TrackCommandLinePaths && sink.RuleID == "TAINT-004" {
					nonArgv = cmp.Or(ti.nonArgv(), e.pathSource(lang, &sink, info, argVars, tainted, inline), helpersNonArgv(st, summaries))
					if ti.param != nil && len(seed) > 0 {
						ti.src = *ti.param // for the summary: a caller chooses the path, too
					}
				}
				fk := stmtFlowKey{sink.RuleID, ti.srcLine, sourceVar}
				environment := onlyEnvironment(lang, &sink, info, v)
				if at, dup := emitted[fk]; dup {
					// The same call under another spelling, or another call: already reported.
					flows[at].NonArgvSource = cmp.Or(flows[at].NonArgvSource, nonArgv)
					flows[at].EnvironmentOnly = flows[at].EnvironmentOnly && environment
					break
				}
				emitted[fk] = len(flows)
				flows = append(flows, taint.Flow{
					Source:          ti.src,
					SourceLine:      ti.srcLine,
					SourceFile:      otherFile(ti.srcFile, unit.FilePath),
					SourceVar:       sourceVar,
					Sink:            sink,
					SinkLine:        st.Line,
					SinkCall:        sink.Call,
					FilePath:        unit.FilePath,
					FuncName:        unit.FuncName,
					Language:        unit.Language,
					Via:             append([]string(nil), ti.via...),
					SinkRole:        sinkRole,
					SQLBuilt:        ti.sqlBuilt || slices.Contains(info.FirstArgSQLVars, v),
					ThroughCall:     ti.throughCall,
					WholeParsed:     ti.parsed && sink.VulnClass == taint.VulnMassAssignment,
					EnvironmentOnly: environment,
					NonArgvSource:   nonArgv,
				})
				break // one flow per sink call is enough
			}
		}

		// 2) Interprocedural sink check: a call to a locally-defined helper whose
		//    summary says a tainted argument reaches a sink inside it emits a
		//    cross-function flow. Only when summary resolution is enabled.
		if summaries != nil {
			through, how := e.interprocSinkFlows(lang, unit, st, tainted, summaries)
			if len(through) > 0 {
				chains = append(append(chains, make([]*sinkWay, len(flows)-len(chains))...), how...)
				flows = append(flows, through...)
			}
		}

		// 3) Record returned variables (for summary observation). A return never
		//    assigns, so it is handled before the assignment logic.
		if len(st.Returns) > 0 {
			returned = append(returned, st.Returns...)
			for _, v := range st.Returns {
				at := cloneTaintInfo(tainted[v])
				for class := range at.checkedAt {
					if !at.clears(class, st.Line) {
						delete(at.cleared, class) // checked after this return, or in a branch above it
					}
				}
				returnedAs = append(returnedAs, at)
				var clean map[taint.VulnClass]bool
				if expr := st.Returned; strings.Contains(expr, "(") {
					for _, class := range allVulnClasses {
						if e.everyMentionCleaned(lang, expr, v, class, quoteArgument{}) {
							if clean == nil {
								clean = map[taint.VulnClass]bool{}
							}
							clean[class] = true
						}
					}
				}
				returnedClean = append(returnedClean, clean)
				if parsesWhole(st.Expr, v) {
					if returnedParsed == nil {
						returnedParsed = map[string]bool{}
					}
					returnedParsed[v] = true
				}
			}
		}

		// 4) Propagation into the assignee.
		if st.Assigns == "" {
			continue
		}
		if scope != nil {
			scope.assigned(st, i, tainted)
		}
		// A conditional assignment is a weak update: the branch may not run, so
		// the variable keeps whatever taint it already had. Without this,
		// `if not param: param = ""` made a tainted param clean, and every flow
		// through the commonest defaulting idiom in Python web code was lost.
		prev, hadPrev := tainted[st.Assigns]
		weak := st.Conditional && hadPrev
		setTaint := func(ti taintInfo) {
			if unit.NumberSet[taint.NameAt{Name: st.Assigns, Line: st.Line}] {
				ti.cleared[taint.VulnSQLInjection] = true
				delete(ti.checkedAt, taint.VulnSQLInjection)
			}
			if weak {
				added := ti.whole
				ti = e.weakMerge(prev, ti)
				ti.whole = ti.whole || st.Adds && added
				ti.open = ti.open || ti.whole
			}
			tainted[st.Assigns] = ti
		}
		clearTaint := func() {
			if !weak {
				delete(tainted, st.Assigns)
			}
		}

		// An allowlist select assigns one of the code's own literals, whatever
		// it read to choose it (see allowlist_select.go).
		if v, ok := unit.AllowlistSelects[st.Line]; ok && v == st.Assigns {
			clearTaint()
			continue
		}

		// A source assignment taints the LHS afresh (a re-source overwrites prior
		// taint/clear state). Sources may be CALLS (request.args.get) or bare
		// ATTRIBUTE chains (request.args, req.query), so both are consulted. A
		// sanitizer wrapping the source on this same line clears its classes.
		if src, ok := e.resolveSource(lang, st); ok {
			cleared := e.sourcesCleared(lang, st.Expr, quoteArgument{})
			for class := range e.helperBindingCleared(lang, st.Expr, st.Line, &src, tainted, summaries) {
				cleared[class] = true
			}
			// sourcesCleared reasons about the RHS EXPRESSION: it clears only the
			// classes cleared on every path from the expression root to a source,
			// which is what distinguishes `int(src())` from `int(src()) + src()`
			// and from a sanitizer sitting beside the source rather than around it.
			//
			// When there is no expression at all it has nothing to reason about,
			// and its empty answer means "unknown", not "nothing was cleared".
			// That is the shell `read` case: the statement binds a variable from
			// stdin with no RHS, while its Calls carry the sanitizer of the
			// pipeline stage that produced that stdin. Only then fall back to the
			// statement's calls — a binding that HAS an expression keeps
			// bindingCleared's precise answer, so no other language is affected.
			//
			// Still class-precise: `@sh` neutralizes command_injection and
			// code_injection only, so a shell-quoted value reaching an SSRF or
			// path-traversal sink is reported exactly as before.
			if strings.TrimSpace(st.Expr) == "" {
				for _, rawCall := range st.Calls {
					for _, class := range e.sanitizerClasses(lang, rawCall) {
						cleared[class] = true
					}
				}
			}
			if e.numberForLog(lang, st, tainted, summaries) {
				cleared[taint.VulnLogInjection] = true
			}
			checkedAt := map[taint.VulnClass][]lineSpan{}
			checked.admit(cleared, checkedAt, st.Assigns, st.Line, st.Reads, e.partialClasses(lang, st.Calls))
			paths.admit(cleared, checkedAt, st, tainted)
			ti := taintInfo{src: src, srcLine: st.Line, cleared: cleared, checkedAt: checkedAt, whole: wholeBinding(lang, st, src, tainted)}
			if st.FieldBinding {
				ti.open = ti.whole || st.OpensObject
			} else {
				ti.open = st.OpensObject || opensAsFilter(st.Expr, ti.whole, requestObject.MatchString)
			}
			e.noteOthers(lang, st, tainted, summaries, &ti)
			setTaint(ti)
			continue
		}

		// Interprocedural return-taint: x = helper(taintedArg) where helper's
		// summary returnsTaintedIf(i) marks x tainted, carrying the source of the
		// tainted argument and the helper in the via chain. Checked before the
		// generic read-propagation so a helper that LAUNDERS taint (returns clean)
		// does not leak via a raw read of its tainted argument.
		if summaries != nil {
			if ti, ok := e.interprocReturnTaint(lang, st, tainted, summaries); ok {
				e.noteOthers(lang, st, tainted, summaries, &ti)
				setTaint(ti)
				continue
			}
			// A lone local-helper call on the RHS (`x = helper(tainted)`) that did
			// NOT return taint is a taint BARRIER: the helper consumed the tainted
			// argument and returned a clean value, so x is clean — even though the
			// raw argument read would otherwise propagate taint. This is what makes
			// a launder-through-helper (return a constant) not over-report. Only a
			// LONE call qualifies; a compound RHS (`x = helper(a) + tainted`) still
			// falls through to conservative read-propagation.
			if e.rhsIsLoneLocalCall(lang, st, summaries) {
				clearTaint()
				continue
			}
		}

		// Does the RHS read any tainted variable? If so, propagate — carrying the
		// most-recently-introduced source and its cleared set.
		var carried *taintInfo
		// A canonicalizer hands the path on: realpath(p) is still p.
		canonical := e.partialClasses(lang, st.Calls)
		first, handed, beside := "", handsOn(st.Calls) || len(canonical) > 0 || lang == "python" && keepsPath(st), newBesideView(lang, st)
		for _, v := range sortedReads(st.Reads) {
			ti, ok := tainted[v]
			if !ok {
				continue
			}
			c := cloneTaintInfo(ti)
			if st.FieldBinding {
				c.whole = itemsOfWhole(lang, st.Expr, tainted)
			} else {
				kept, parsed := keepsWhole(st.Expr, v), parsesWhole(st.Expr, v)
				c.whole = c.whole && kept || parsed
				c.parsed = c.parsed && kept || parsed
				c.open = parsed || c.open && opensAsFilter(st.Expr, false, isOrUnder(v))
			}
			if st.FieldBinding {
				c.open = c.whole || st.OpensObject
			}
			c.sqlBuilt = c.sqlBuilt || slices.Contains(st.SQLVars, v)
			if (!handed || c.logText != nil) && !beside.holds(v) {
				c.logText = nil
				c.throughCall = c.throughCall || !handed
			}
			carried = &c
			first = v
			break
		}
		if carried != nil && !st.FieldBinding {
			spreadBeside(carried, st.Expr, st.Reads, tainted)
		}
		if carried == nil {
			// LHS reassigned from untainted data: it becomes clean.
			clearTaint()
			continue
		}

		// Compute the classes this statement's sanitizer calls clear.
		cleared := carried.cleared
		if carried.checkedAt == nil {
			carried.checkedAt = map[taint.VulnClass][]lineSpan{}
		}
		checkedAt := carried.checkedAt
		// Every other tainted value whose text goes in as well counts: the result is
		// clean only of what all of them are, and handed on if one is. A call's result,
		// such as a row found by a value, is not that value and does not (#1445).
		for _, v := range st.Reads {
			ti, ok := tainted[v]
			if !ok || v == first || ti.throughCall || !beside.holds(v) {
				continue
			}
			carried.addLogText(ti, st.Line)
			carried.throughCall = false
			logExempt := ti.src.Excludes(taint.VulnLogInjection) && ti.logText == nil
			maps.DeleteFunc(cleared, func(c taint.VulnClass, _ bool) bool {
				return !ti.cleared[c] && (c != taint.VulnLogInjection || !logExempt)
			})
			for class, spans := range ti.checkedAt {
				if class == taint.VulnLogInjection && logExempt {
					continue
				}
				if a, ok := checkedAt[class]; ok {
					spans = both(a, spans)
				}
				checkedAt[class] = spans
			}
		}
		// An HTML decoder in the statement undoes an escaper beside it
		// (decodeForHTML(encodeForHTML(p))): XSS stays.
		decodes := len(htmlDecoded(st)) > 0
		for _, rawCall := range st.Calls {
			for _, class := range e.sanitizerClasses(lang, rawCall) {
				if class == taint.VulnXSS && decodes || !cleared[class] && e.anyRaw(lang, st, tainted, class) {
					continue
				}
				cleared[class] = true
				delete(checkedAt, class) // cleaned, not only checked
			}
		}
		if e.numberForLog(lang, st, tainted, summaries) {
			cleared[taint.VulnLogInjection] = true
			delete(checkedAt, taint.VulnLogInjection)
			carried.logText = nil
		}
		checked.admit(cleared, checkedAt, st.Assigns, st.Line, st.Reads, canonical)
		paths.admit(cleared, checkedAt, st, tainted)
		carried.cleared, carried.checkedAt = cleared, checkedAt
		e.noteOthers(lang, st, tainted, summaries, carried)
		setTaint(*carried)
	}

	if scope != nil {
		scope.before(len(unit.Stmts), unit, tainted)
	}
	return passResult{flows: flows, chains: chains, suppressed: suppressed, state: tainted, returned: returned, returnedAs: returnedAs, returnedClean: returnedClean, returnedParsed: returnedParsed}
}

// interprocSinkFlows returns cross-function flows for a statement's calls to
// locally-defined helpers whose summaries say a tainted argument reaches a sink
// inside the helper. It maps each positional argument to the callee parameter of
// the same index, and suppresses the flow when the helper sanitized that
// parameter for the sink's class.
func (e *StructuralEngine) interprocSinkFlows(lang string, unit *taint.Unit, st *taint.Statement, tainted map[string]taintInfo, summaries map[string]*funcSummary) ([]taint.Flow, []*sinkWay) {
	var out []taint.Flow
	var chains []*sinkWay
	for _, call := range callsOf(st, sortedReads(st.Calls)) {
		sum := resolveLocalCallee(call.name, summaries)
		if sum == nil || len(sum.sinksArg) == 0 || !call.known {
			continue
		}
		flows, ways := e.argumentFlows(lang, unit, st, tainted, summaries, sum, call.args)
		out, chains = append(out, flows...), append(chains, ways...)
	}
	return out, chains
}

// argumentFlows are the flows through one call of a helper.
func (e *StructuralEngine) argumentFlows(lang string, unit *taint.Unit, st *taint.Statement, tainted map[string]taintInfo, summaries map[string]*funcSummary, sum *funcSummary, call taint.SinkArgInfo) ([]taint.Flow, []*sinkWay) {
	var out []taint.Flow
	var chains []*sinkWay
	for _, info := range byParameter(lang, call, sum) {
		for argIdx := range info.PositionalVars {
			sinks, has := sum.sinksArg[argIdx]
			if !has {
				continue
			}
			for _, op := range e.argOperands(lang, info, argIdx, tainted, st.Line, summaries) {
				// One flow per sink the parameter reaches: a helper that
				// logs its argument and then runs it in a shell is two
				// defects, and stopping at the first sink in the summary
				// hid the second.
				reached := map[argSinkAt]bool{}
				for _, as := range sinks {
					op := op
					if op.ti.param != nil && as.sink.RuleID == "TAINT-004" {
						op.ti.src = *op.ti.param // for the summary, as at a sink
					}
					at := argSinkAt{file: as.file, rule: as.sink.RuleID, line: as.line}
					if reached[at] {
						continue
					}
					if as.sink.VulnClass == taint.VulnMassAssignment && !op.ti.whole && !as.parsed {
						continue // the caller passes a field, not the whole request object
					}
					// A literal handed on is an object the client shapes only by
					// what it spreads (opensAsFilter).
					if as.sink.VulnClass == taint.VulnCallerFilter && (!op.ti.open || argIdx < len(info.PositionalArgs) &&
						op.sourceVar != "" && !opensAsFilter(info.PositionalArgs[argIdx], false, isOrUnder(op.sourceVar))) {
						continue // the caller passes a value, not an object the client shaped
					}
					if as.sink.VulnClass == taint.VulnCallerFilter && argIdx < len(info.PositionalArgs) &&
						ownedArgument(unit, info.PositionalArgs[argIdx], op.sourceVar, st.Line) {
						continue // the caller set the owner before handing the filter on
					}
					if as.sink.VulnClass == taint.VulnNoSQLInjection && !nosqlValue(lang, unit, op.ti) {
						continue // the caller passes a string, or nothing the client sent
					}
					if op.ti.clearsSink(&as.sink, st.Line) || op.ti.src.Excludes(as.sink.VulnClass) {
						continue // caller already sanitized for this class, or the source's value cannot reach it
					}
					if buildsPath[as.sink.Call] && sum.checksClass[argIdx][as.sink.VulnClass] {
						continue // the function builds a path and checks it before it returns
					}
					if argIdx < len(info.PositionalArgs) && e.slotSanitizes(lang, info.PositionalArgs[argIdx], op.sourceVar, as.sink.VulnClass) {
						continue // the argument itself is wrapped: helper(escape(x))
					}
					if as.environment && handedByName(call.KeywordArgs, sum, argIdx) {
						continue // execute(cmd, env=os.environ.copy()): not the command
					}
					if op.ti.src.Kind == SourceParameter && as.chain != nil && as.chain.calls >= maxWay {
						continue
					}
					chain := &sinkWay{
						calls: 1,
						via:   append(append([]string(nil), op.ti.via...), sum.name),
						step:  &taint.CallStep{File: unit.FilePath, Line: st.Line, Func: stepFunc(unit)},
						next:  as.chain,
					}
					if as.chain != nil {
						chain.calls += as.chain.calls
					}
					// Reported at the sink, inside the function that reaches
					// it (ADR 0007); this call is the first step of the path.
					sinkFile, sinkLine, sinkFn := as.file, as.line, as.fn
					if sinkLine == 0 {
						sinkFile, sinkLine, sinkFn = unit.FilePath, st.Line, unit.FuncName
					}
					// Written out for what is reported; a summary shares the callee's.
					var via []string
					var path []taint.CallStep
					if op.ti.src.Kind != SourceParameter {
						via, path = chain.written()
						chain = nil
					}
					chains = append(chains, chain)
					srcFile := op.ti.srcFile
					if srcFile == "" {
						srcFile = unit.FilePath
					}
					srcFile = otherFile(srcFile, sinkFile)
					if e.TrackCommandLinePaths && as.sink.RuleID == "TAINT-004" {
						as.nonArgvSource = cmp.Or(as.nonArgvSource, op.ti.nonArgv(), helpersNonArgv(st, summaries))
					}
					out = append(out, taint.Flow{
						Source:     op.ti.src,
						SourceLine: op.ti.srcLine,
						SourceVar:  op.sourceVar,
						Sink:       as.sink,
						SinkLine:   sinkLine,
						SinkCall:   as.sink.Call,
						FilePath:   sinkFile,
						FuncName:   sinkFn,
						Language:   unit.Language,
						Via:        via,
						SourceFile: srcFile,
						Path:       path,
						// The helper's summary holds only what it hands on;
						// what the caller bound through a call is still the
						// caller's to report.
						ThroughCall:     op.ti.throughCall,
						WholeParsed:     as.sink.VulnClass == taint.VulnMassAssignment && (as.parsed || op.ti.parsed),
						EnvironmentOnly: as.environment,
						NonArgvSource:   as.nonArgvSource,
					})
					reached[at] = true
				}
			}
		}
	}
	if e.TrackCommandLinePaths && len(out) > 1 {
		sources := map[argSinkAt]taint.SourceKind{}
		for i := range out {
			if f := &out[i]; f.NonArgvSource != "" {
				sources[argSinkAt{file: f.FilePath, rule: f.Sink.RuleID, line: f.SinkLine}] = f.NonArgvSource
			}
		}
		for i := range out {
			out[i].NonArgvSource = sources[argSinkAt{file: out[i].FilePath, rule: out[i].Sink.RuleID, line: out[i].SinkLine}]
		}
	}
	return out, chains
}

func (ti taintInfo) nonArgv() taint.SourceKind {
	if kind := ti.src.Kind; kind != "" && kind != taint.SourceArgv && kind != SourceParameter {
		return kind
	}
	return ti.nonArgvSource
}

func parameterRank(ti taintInfo) int {
	if ti.parameter() != nil {
		return 0
	}
	return 1
}

func nonArgvReads(vars []string, tainted map[string]taintInfo) taint.SourceKind {
	for _, v := range vars {
		if kind := tainted[v].nonArgv(); kind != "" {
			return kind
		}
	}
	return ""
}

// noteOthers records in ti, a value of argv or of a parameter, what else st may put into
// it: from a variable it reads, the expression, or what a function of the file returns.
// Which argument such a function hands on is not asked: the usual severity is the safe side.
func (e *StructuralEngine) noteOthers(lang string, st *taint.Statement, tainted map[string]taintInfo, summaries map[string]*funcSummary, ti *taintInfo) {
	if !e.TrackCommandLinePaths || ti.src.Kind != taint.SourceArgv && ti.src.Kind != SourceParameter {
		return
	}
	ti.nonArgvSource = cmp.Or(ti.nonArgvSource, nonArgvReads(st.Reads, tainted), e.readNonArgv(lang, st), helpersNonArgv(st, summaries))
	for _, v := range st.Reads {
		ti.param = cmp.Or(ti.param, tainted[v].parameter())
	}
}

// parameter is the parameter that the value comes from, also beside argv.
func (ti taintInfo) parameter() *taint.Source {
	if ti.src.Kind == SourceParameter {
		return &ti.src
	}
	return ti.param
}

// readNonArgv is a source other than argv that an assignment or a return reads itself.
// It asks the calls and chains of the statement: not every language has its text.
func (e *StructuralEngine) readNonArgv(lang string, st *taint.Statement) taint.SourceKind {
	for _, call := range st.Calls {
		if src, ok := e.sourceCalled(lang, call); ok && src.Kind != taint.SourceArgv {
			return src.Kind
		}
	}
	for _, chain := range st.Chains {
		if src, ok := e.sourceRead(lang, chain); ok && src.Kind != taint.SourceArgv {
			return src.Kind
		}
	}
	return cmp.Or(e.inlineNonArgv(lang, st.Expr), e.inlineNonArgv(lang, st.Returned))
}

func helpersNonArgv(st *taint.Statement, summaries map[string]*funcSummary) (kind taint.SourceKind) {
	for _, call := range sortedReads(st.Calls) {
		if sum := resolveLocalCallee(call, summaries); sum != nil {
			kind = cmp.Or(kind, sum.returnsNonArgv)
			if sum.returnsSource != nil {
				kind = cmp.Or(kind, sum.returnsSource.nonArgv())
			}
		}
	}
	return kind
}

func (e *StructuralEngine) inlineNonArgv(lang, code string) taint.SourceKind {
	if lang == "shell" {
		for _, name := range shellNamedExpansions(code) {
			if src, ok := e.cat.Source(lang, name); ok && src.Kind != taint.SourceArgv {
				return src.Kind
			}
		}
		return ""
	}
	var kind taint.SourceKind
	e.walkInlineSources(lang, code, quoteArgument{}, func(src taint.Source, _ map[taint.VulnClass]bool) {
		kind = cmp.Or(kind, (taintInfo{src: src}).nonArgv())
	})
	return kind
}

// pathSource is a source other than argv in any operand of a sink that is a path, not only
// the one the finding names: of shutil.copy(argv, request) the second is written to.
func (e *StructuralEngine) pathSource(lang string, sink *taint.Sink, info taint.SinkArgInfo, vars []string, tainted map[string]taintInfo, inline map[string]inlineOperand) (kind taint.SourceKind) {
	for _, v := range vars {
		op, isInline := inline[v]
		if !onlyBesidePath(sink, info, v) && (!isInline || !optionBesidePath(sink, info, op.slot)) {
			kind = cmp.Or(kind, tainted[v].nonArgv(), op.info.nonArgv())
		}
	}
	if len(info.PositionalArgs) == 0 { // of Go and others only the text of each argument is known
		for i, text := range info.ArgTexts {
			if !optionBesidePath(sink, info, i) {
				kind = cmp.Or(kind, e.inlineNonArgv(lang, text))
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(info.KeywordArgs)) {
		if !besidePath[sink.Call][name] { // copy(argv, dst=request)
			kind = cmp.Or(kind, nonArgvReads(info.KeywordVars[name], tainted), e.inlineNonArgv(lang, info.KeywordArgs[name]))
		}
	}
	return kind
}

// argSinkAt is one sink a helper's parameter reaches: where it is and which
// rule it is.
type argSinkAt struct {
	file, rule string
	line       int
}

var goKey = regexp.MustCompile(`([{,]\s*)[A-Za-z_]\w*\s*:`)

// slotSanitizes reports whether, in one argument's code, the variable v is
// passed, wherever it stands, through a sanitizer for class -- `helper(Util.escape(v))`. A direct
// sink already honours a wrapping sanitizer; a local helper did not, so a
// value escaped on its way into the helper was reported by the helper's own
// sink. Found on Jenkins' FormFieldValidator: error(msg) escapes before it
// writes.
func (e *StructuralEngine) slotSanitizes(lang, code, v string, class taint.VulnClass) bool {
	if lang == "go" {
		code = goKey.ReplaceAllString(code, "$1") // of a struct or a map, as far as this can tell
	}
	return v != "" && e.everyMentionCleaned(lang, code, v, class, commandArgument(lang, code))
}

// helperClears reports whether every mention of v in the arguments of a sink call
// is one a local function clears of class before it returns: open(confined(p)) is
// judged like path = confined(p); open(path) (#1408).
//
// What is done with the result may undo it (unquote(quoted(p)), quoted(p)[1:]), so
// the call has to be the argument itself, or stand in something that only puts text
// together. What nox can't be sure of clears nothing: this takes findings away.
func helperClears(info taint.SinkArgInfo, v string, class taint.VulnClass, summaries map[string]*funcSummary) bool {
	if len(summaries) == 0 {
		return false
	}
	found := false
	var clears func(code string) bool
	clears = func(code string) bool {
		calls, rest := topLevelCallsRest(code)
		if containsWord(rest, v) {
			return false
		}
		for _, c := range calls {
			if containsWord(c.callee, v) {
				return false // p.strip() + quoted(p)
			}
			if !containsWord(c.codeArgs, v) {
				continue
			}
			if !onlyJoined(code[c.end:]) {
				return false
			}
			sum := ownFunction(code[:c.start], c.callee, summaries)
			if sum == nil && !joinsText(code[:c.start], c.callee) {
				return false
			}
			for i, arg := range splitTopLevelArgs(c.codeArgs) {
				switch {
				case !containsWord(arg, v):
				case strings.HasPrefix(strings.TrimSpace(arg), "*") || strings.Contains(arg, "..."):
					return false // unpacked: which parameter gets it is unknown
				case sum == nil:
					if !clears(arg) {
						return false
					}
				case !sum.sanitizesClass[sum.paramIndex(arg, i)][class]:
					return false
				default:
					found = true
				}
			}
		}
		return true
	}
	for _, arg := range info.PositionalArgs {
		if !clears(arg) {
			return false
		}
	}
	for _, arg := range info.KeywordArgs {
		if !clears(arg) {
			return false
		}
	}
	return found
}

// ownFunction is the summary of the local function called by callee behind before,
// or nil: a bare name or a method of the same object. other.quoted(p) is another
// object's.
func ownFunction(before, callee string, summaries map[string]*funcSummary) *funcSummary {
	if strings.HasSuffix(strings.TrimRight(before, " \t\r\n"), ".") {
		return nil // a method of a result: other().quoted(p)
	}
	if dot := strings.LastIndexByte(callee, '.'); dot >= 0 && !ownObject[callee[:dot]] {
		return nil
	}
	return resolveLocalCallee(callee, summaries)
}

var ownObject = map[string]bool{"self": true, "this": true, "cls": true}

// textJoiners put texts together, or make a text of one, and leave each as it is.
var textJoiners = map[string]bool{
	"str": true, "String": true, "String.valueOf": true, "strval": true,
	"os.path.join": true, "path.join": true, "path.Join": true, "filepath.Join": true, "strings.Join": true, "String.format": true, "String.join": true, "fmt.Sprintf": true,
}

// joinsText reports whether the call puts texts together: a known function, or format
// or join of a text, which is blank here: 'ls {}'.format(quoted(p)).
func joinsText(before, callee string) bool {
	if textJoiners[callee] {
		return true
	}
	of, isMethod := strings.CutSuffix(strings.TrimRight(before, " \t\r\n"), ".")
	of = strings.TrimRight(of, " \t\r\n")
	return isMethod && (callee == "format" || callee == "join") && (of == "" || strings.IndexByte("+(", of[len(of)-1]) >= 0)
}

// onlyJoined reports whether after, the code behind a call, leaves its result as it
// is: the end, or text put behind it, also behind the brackets around it.
func onlyJoined(after string) bool {
	after = strings.TrimLeft(after, " \t\r\n)")
	if strings.HasPrefix(after, "}") { // in an f-string, before its next part
		after = strings.TrimLeft(after, " \t\r\n)}")
		return after == "" || after[0] == '+' || after[0] == '{'
	}
	return after == "" || after[0] == '+'
}

// namedArg is an argument passed by name: raw=p, raw: p.
var namedArg = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*(?:=[^=>]|:[^:])`)

// paramIndex is the parameter that arg, the argument at i, is given to, or -1.
func (s *funcSummary) paramIndex(arg string, i int) int {
	if m := namedArg.FindStringSubmatch(arg); m != nil {
		return slices.Index(s.params, m[1])
	}
	return i
}

// containsWord reports whether ident occurs in code as a whole identifier.
func containsWord(code, ident string) bool {
	for i := strings.Index(code, ident); i >= 0; {
		end := i + len(ident)
		if (i == 0 || !isIdentPart(code[i-1])) && (end == len(code) || !isIdentPart(code[end])) {
			return true
		}
		next := strings.Index(code[i+1:], ident)
		if next < 0 {
			break
		}
		i += 1 + next
	}
	return false
}

// interprocReturnTaint checks whether st is `lhs = helper(args...)` for a local
// helper whose summary returnsTaintedIf(i) with a tainted argument in position i.
// It returns the taint state to assign to lhs (carrying the argument's source and
// extending the via chain) and ok=true when so. A helper that sanitized the
// parameter for all classes still returns tainted (the value is dangerous for the
// remaining classes) — the cleared set is carried through.
func (e *StructuralEngine) interprocReturnTaint(lang string, st *taint.Statement, tainted map[string]taintInfo, summaries map[string]*funcSummary) (taintInfo, bool) {
	for _, rawCall := range slices.Compact(sortedReads(st.Calls)) {
		sum := resolveLocalCallee(rawCall, summaries)
		if sum == nil {
			continue
		}
		// A getter returns request data whatever it is passed.
		if sum.returnsSource != nil {
			ti := sum.returnsSource.fromGetter(sum.name)
			if ti.logText != nil && !resultOf(st.Expr, rawCall) {
				ti.logText = nil
			}
			return ti, true
		}
		if len(sum.returnsTaintedIf) == 0 {
			continue
		}
		var args []taint.SinkArgInfo
		for _, call := range callsOf(st, []string{rawCall}) {
			if call.known {
				args = append(args, byParameter(lang, call.args, sum)...)
			}
		}
		// The result carries every tainted argument it returns. It names the first, and is
		// clean only of what all of them are.
		var out taintInfo
		found := false
		for _, info := range args {
			for argIdx := range info.PositionalVars {
				if !sum.returnsTaintedIf[argIdx] {
					continue
				}
				for _, op := range e.argOperands(lang, info, argIdx, tainted, st.Line, summaries) {
					ti := cloneTaintInfo(op.ti)
					for c, val := range sum.sanitizesClass[argIdx] {
						ti.cleared[c] = val
						if val {
							delete(ti.checkedAt, c) // cleaned, not only checked
						}
					}
					parsed := sum.returnsParsed[argIdx] && resultOf(st.Expr, rawCall)
					if found {
						ti = e.weakMerge(out, ti)
						out.cleared, out.checkedAt, out.nonArgvSource = ti.cleared, ti.checkedAt, ti.nonArgvSource
						// The object that the client filled may be what comes back.
						out.whole, out.parsed, out.open = out.whole || parsed, out.parsed || parsed, out.open || parsed
						continue
					}
					via := append(append([]string(nil), op.ti.via...), sum.name)
					via = append(via, sum.returnVia[argIdx]...)
					out = taintInfo{src: op.ti.src, srcLine: op.ti.srcLine, srcFile: op.ti.srcFile, cleared: ti.cleared, checkedAt: ti.checkedAt, via: via, whole: parsed, parsed: parsed, open: parsed, nonArgvSource: ti.nonArgvSource}
					if ti.logText != nil && sum.textReturn != "" && sum.textReturn == sum.params[argIdx] && resultOf(st.Expr, rawCall) &&
						argIdx < len(info.PositionalArgs) && (op.sourceVar == "" ||
						newBesideView(lang, &taint.Statement{Expr: info.PositionalArgs[argIdx]}).holds(op.sourceVar)) {
						origin := *ti.logText
						origin.via = append(append(slices.Clone(origin.via), sum.name), sum.returnVia[argIdx]...)
						out.logText = &origin
					}
					found = true
				}
			}
		}
		if found {
			return out, true
		}
	}
	return taintInfo{}, false
}

// rhsIsLoneLocalCall reports whether st's assignment RHS is exactly a single
// call to a locally-defined helper, with no free variable read outside that
// call's arguments — the `x = helper(args)` shape where the helper is
// authoritative for x's taint. It is used to treat a non-taint-returning helper
// as a barrier. A compound RHS (multiple calls, or a bare variable read
// alongside the call) returns false so conservative read-propagation still runs.
func (e *StructuralEngine) rhsIsLoneLocalCall(lang string, st *taint.Statement, summaries map[string]*funcSummary) bool {
	call, ok := loneCall(lang, st)
	if !ok || !jvmCallIsOwnMethod(lang, st, call) {
		return false
	}
	sum := resolveLocalCallee(call, summaries)
	if sum == nil {
		return false
	}
	// Every variable the statement reads must be an argument of the sole call;
	// any read outside the call means the RHS is compound and taint could enter
	// by a path the helper's summary does not cover.
	info, ok := lookupSinkArg(st, call)
	if !ok {
		return false
	}
	// Permitted reads: the call's argument variables plus the callee chain's own
	// identifiers (the callee name leaks into Reads as the head of the chain,
	// e.g. `wrap` in `x = wrap(cmd)`; it is not a data read).
	permitted := map[string]struct{}{}
	for _, v := range info.TaintedArgVars {
		permitted[v] = struct{}{}
	}
	for _, seg := range strings.Split(call, ".") {
		permitted[seg] = struct{}{}
	}
	for _, r := range st.Reads {
		if _, ok := permitted[r]; !ok {
			return false
		}
	}
	return true
}

// loneCall returns the one call on st's right-hand side. In Java and Kotlin
// that includes a method called on an object constructed in place with no
// arguments, `new Helper().run(a, b)` (Kotlin `Helper().run(a, b)`): the
// statement's calls are the constructor and the method, and an object built
// from nothing carries no request data, so the method's summary decides the
// result as it does for `run(a, b)` or `this.run(a, b)`. A constructor that
// takes arguments could carry taint into the object, and is not a lone call.
func loneCall(lang string, st *taint.Statement) (string, bool) {
	if len(st.Calls) == 1 {
		return st.Calls[0], true
	}
	if len(st.Calls) != 2 || (lang != "java" && lang != "kotlin") {
		return "", false
	}
	for i, ctor := range st.Calls {
		method := st.Calls[1-i]
		name, isMethod := strings.CutPrefix(method, ctor+".")
		if !isMethod || strings.Contains(name, ".") || strings.Contains(ctor, ".") {
			continue
		}
		if ctor == "" || ctor[0] < 'A' || ctor[0] > 'Z' {
			continue
		}
		if info, found := lookupSinkArg(st, ctor); found {
			for _, slot := range info.PositionalVars {
				if len(slot) > 0 {
					return "", false
				}
			}
		}
		return method, true
	}
	return "", false
}

// jvmCallIsOwnMethod reports, for Java and Kotlin, whether call names a method
// of this file's own classes: called bare, on `this` or `super`, or on an
// object constructed in place (loneCall). A call on any other receiver --
// `thing.doSomething(p)` on an interface declared elsewhere -- is that type's
// method, and only shares a name with a local one; its summary cannot make the
// call a barrier. Other languages are unchanged.
func jvmCallIsOwnMethod(lang string, st *taint.Statement, call string) bool {
	if lang != "java" && lang != "kotlin" {
		return true
	}
	recv, _, hasRecv := strings.Cut(call, ".")
	if !hasRecv {
		return true
	}
	if strings.Count(call, ".") != 1 {
		return false
	}
	switch recv {
	case "this", "super":
		return true
	}
	// The constructed-in-place form: the constructor is the statement's other
	// call (loneCall has checked it takes no arguments).
	return len(st.Calls) == 2 && slices.Contains(st.Calls, recv)
}

// resolveLocalCallee resolves a raw call chain to a locally-defined function's
// summary by matching its dotted suffixes against the summary map. Best-effort:
// a bare local name (run, wrap) resolves; a chain whose suffix is a local name
// also resolves. An unknown callee returns nil — we never invent a summary,
// which keeps unknown/cross-file calls fail-safe (no false positive).
func resolveLocalCallee(rawCall string, summaries map[string]*funcSummary) *funcSummary {
	// A call the call graph bound to a function in another file (ADR 0007)
	// is keyed by the exact call, and wins: it was resolved by the file's
	// imports, not by a name that happens to match.
	if sum, ok := summaries[externalKey(rawCall)]; ok {
		return sum
	}
	for _, key := range suffixKeys(rawCall) {
		if sum, ok := summaries[key]; ok {
			return sum
		}
	}
	return summaries[rawCall]
}

// cloneTaintInfo deep-copies a taintInfo so mutation of one variable's cleared
// set or via chain never aliases another's.
func cloneTaintInfo(ti taintInfo) taintInfo {
	cleared := make(map[taint.VulnClass]bool, len(ti.cleared))
	for k, v := range ti.cleared {
		cleared[k] = v
	}
	ti.cleared, ti.checkedAt, ti.via = cleared, maps.Clone(ti.checkedAt), append([]string(nil), ti.via...)
	return ti
}

// otherFile is file when it is not the reporting file, else empty: a flow
// names its source's file only when the source is elsewhere.
func otherFile(file, reporting string) string {
	if file == reporting {
		return ""
	}
	return file
}

// sortedReads returns a deterministically ordered copy of a read/call slice so
// the "first tainted read" chosen during propagation is stable across runs
// regardless of map iteration or extractor ordering quirks.
func sortedReads(reads []string) []string {
	out := append([]string(nil), reads...)
	sortStrings(out)
	return out
}

// inlineSanitized returns, per variable, the vuln classes a sanitizer call in
// this statement neutralizes for it. It handles sanitizers applied at the sink
// call site rather than in a prior assignment. Shell quoters are checked in
// the argument itself because another operation can undo their quoting.
// A variable read by a sanitizer call is considered cleared for every class that
// sanitizer covers. ever also counts the calls before the last one of a sanitizer.
func (e *StructuralEngine) inlineSanitized(lang string, st *taint.Statement) (out, ever map[string]map[taint.VulnClass]bool) {
	out, ever = map[string]map[taint.VulnClass]bool{}, map[string]map[taint.VulnClass]bool{}
	decoded, unproven := htmlDecoded(st), e.callsUnprovenQuote(st)
	for _, call := range callsOf(st, st.Calls) {
		quote := shellQuoters[lang]
		for _, c := range e.sanitizerClasses(lang, call.name) {
			if c == taint.VulnCommandInjection && quote != "" && !unproven && (call.name == quote || strings.HasSuffix(call.name, "."+quote)) {
				continue
			}
			for _, v := range call.args.TaintedArgVars {
				if c == taint.VulnXSS && decoded[v] {
					continue
				}
				put(ever, v, c)
				if !call.earlier {
					put(out, v, c)
				}
			}
		}
	}
	return out, ever
}

func put(m map[string]map[taint.VulnClass]bool, v string, c taint.VulnClass) {
	if m[v] == nil {
		m[v] = map[taint.VulnClass]bool{}
	}
	m[v][c] = true
}

// htmlDecoders undo HTML escaping: ESAPI's decodeForHTML, Commons'
// unescapeHtml/3/4, Spring's HtmlUtils.htmlUnescape. Keyed by method name.
var htmlDecoders = map[string]bool{
	"decodeForHTML": true, "unescapeHtml": true, "unescapeHtml3": true,
	"unescapeHtml4": true, "htmlUnescape": true,
}

// htmlDecoded returns the variables an HTML decoder in st reads. An escaper
// inside a decoder in the same statement -- decodeForHTML(encodeForHTML(p)) --
// is undone, so it does not clear XSS for them.
func htmlDecoded(st *taint.Statement) map[string]bool {
	out := map[string]bool{}
	for _, rawCall := range st.Calls {
		name := rawCall[strings.LastIndex(rawCall, ".")+1:]
		if !htmlDecoders[name] {
			continue
		}
		if info, ok := lookupSinkArg(st, rawCall); ok {
			for _, v := range info.TaintedArgVars {
				out[v] = true
			}
		}
	}
	return out
}

// resolveSink resolves a raw extracted call chain to a catalog Sink by trying
// its dotted suffixes longest-first. Returns the sink with its canonical Call.
func (e *StructuralEngine) resolveSink(lang, rawCall string) (taint.Sink, bool) {
	if lang == "csharp" && dapperCall.MatchString(rawCall) {
		return e.cat.IsSink(lang, "DbConnection.Query")
	}
	for _, key := range suffixKeys(rawCall) {
		if s, ok := e.cat.IsSink(lang, key); ok {
			if receiverDisqualifies(lang, rawCall, key) || writesToConsole(lang, rawCall, s.VulnClass) {
				return taint.Sink{}, false
			}
			return s, true
		}
	}
	if key, ok := pythonConnectFactoryKey(lang, rawCall); ok {
		if s, ok := e.cat.IsSink(lang, key); ok {
			return s, true
		}
	}
	return taint.Sink{}, false
}

// pythonConnectFactoryKey names the connection a factory call produces when
// the SQL method is called on it directly: `sqlite3.connect("x.db").execute(q)`
// is `connection.execute(q)`. The catalog names Python's SQL sinks by receiver,
// and a local bound to a connect() result already stands for `connection`
// (receivers.go). The inline form has no local to bind, so its chain reads
// `sqlite3.connect.execute` and no catalog suffix matched it, although
// `sqlite3.connect("x.db").cursor().execute(q)` did.
func pythonConnectFactoryKey(lang, rawCall string) (string, bool) {
	if lang != "python" && lang != "py" {
		return "", false
	}
	segs := strings.Split(rawCall, ".")
	for i := len(segs) - 2; i >= 0; i-- {
		if segs[i] == "connect" {
			return "connection." + strings.Join(segs[i+1:], "."), true
		}
	}
	return "", false
}

// rubyKernelSinks are Ruby's Kernel command sinks. They are called without a
// receiver (or through Kernel/Process); matched by suffix, `conn.exec(sql)` on
// a pg connection and any object's own `exec` method read as command
// injection.
var rubyKernelSinks = map[string]bool{"exec": true, "system": true, "spawn": true}

// writesToConsole reports a JVM output call that writes to the process's
// console, which no browser reads: System.out / System.err in Java and Kotlin,
// and Kotlin's receiverless println / print, which ARE stdout. The XSS sinks
// are keyed by method name (println, print, write), so these read as
// cross-site scripting. A writer that reaches the response keeps the sink.
func writesToConsole(lang, rawCall string, class taint.VulnClass) bool {
	if class != taint.VulnXSS || (lang != "java" && lang != "kotlin") {
		return false
	}
	recv, _, hasRecv := strings.Cut(rawCall, ".")
	if !hasRecv {
		return lang == "kotlin" && (rawCall == "println" || rawCall == "print")
	}
	if recv != "System" {
		return false
	}
	return strings.HasPrefix(rawCall, "System.out.") || strings.HasPrefix(rawCall, "System.err.")
}

// receiverDisqualifies reports a receiver that makes a bare-name sink some
// other object's method.
func receiverDisqualifies(lang, rawCall, key string) bool {
	if lang == "csharp" && key == "GetStringAsync" {
		return cacheNamed.MatchString(rawCall) // IDistributedCache has one, too, and asks no server for an address
	}
	// In Java and Kotlin a call on exactly `super` or `this` is the enclosing
	// class's own method: `super.execute(file, name)` is not JDBC's
	// Statement.execute. A field receiver (`this.statement.execute`) is still
	// the library object and keeps the sink.
	if lang == "java" || lang == "kotlin" {
		recv := strings.TrimSuffix(rawCall, "."+key)
		return recv != rawCall && (recv == "super" || recv == "this")
	}
	if lang != "ruby" || !rubyKernelSinks[key] || rawCall == key {
		return false
	}
	switch strings.TrimSuffix(rawCall, "."+key) {
	case "Kernel", "Process":
		return false
	}
	return true
}

// resolveSource returns the source introduced by st, matching both its call
// chains and its bare attribute chains against the catalog by dotted-suffix. A
// source CALL (request.args.get) and a source ATTRIBUTE (request.args) both
// taint the assignee. Calls are tried before attribute chains so the most
// specific match wins.
func (e *StructuralEngine) resolveSource(lang string, st *taint.Statement) (taint.Source, bool) {
	for _, rawCall := range st.Calls {
		if s, ok := e.sourceForChain(lang, rawCall); ok {
			return s, true
		}
	}
	for _, chain := range st.Chains {
		if s, ok := e.sourceRead(lang, chain); ok {
			return s, true
		}
	}
	for _, name := range sortedReads(st.Reads) {
		if s, ok := e.importedSource(lang, name); ok {
			return s, true
		}
	}
	return taint.Source{}, false
}

// sourceForChain resolves one call/attribute chain to a catalog source, matching
// both by dotted SUFFIX (to strip a framework/import prefix — flask.request.args
// → request.args) AND by dotted PREFIX (to strip a trailing member accessor read
// off an attribute-source — req.query.id → req.query, request.values.get →
// request.values). This closes F2: the dominant Express `req.query.<param>` /
// `req.body.<field>` pattern and the Python `request.values.get` /
// `request.cookies.get` accessors all read a member off a catalog attribute-
// source, appending a segment the catalog does not (and should not) enumerate.
//
// WHY a prefix match is safe: a value derived from any member of an untrusted
// object is itself untrusted, so once a chain's prefix is a known source the
// whole chain is tainted. Precision is preserved by requiring a STRIPPED prefix
// to remain multi-segment (contain a dot): the exact key is honored at any length
// (bare sources like `input`, `_GET`, `fetch` keep working), but trailing
// accessors are only peeled back to a still-qualified source (req.query), never
// down to a single bare token that would swallow every `x.y` member read.
func (e *StructuralEngine) sourceForChain(lang, chain string) (taint.Source, bool) {
	for _, key := range e.sourceKeys(lang, chain) {
		// Exact suffix (any length) — preserves prior bare-source behavior.
		if s, ok := e.cat.Source(lang, key); ok {
			return s, true
		}
		// Peel trailing accessor segments off the suffix, stopping before the key
		// would collapse to a single bare token.
		for {
			dot := strings.LastIndexByte(key, '.')
			if dot < 0 {
				break
			}
			key = key[:dot]
			if !strings.Contains(key, ".") {
				break // single bare token: too broad to match a member read against
			}
			if s, ok := e.cat.Source(lang, key); ok {
				return s, true
			}
		}
	}
	return taint.Source{}, false
}

// inlineOperand is a catalog source appearing DIRECTLY as a sink argument in one
// statement — sink(source()) (F1). It carries a synthetic variable name (so the
// ordinary tainted-variable sink logic can consume it), the positional slot it
// occupies, whether that slot is an argument VECTOR (a leading `[` first arg is
// not a tainted command string), and the source's taint state — including any
// vuln classes a sanitizer wrapping the source at the call site already cleared.
type inlineOperand struct {
	name   string
	slot   int
	vector bool
	info   taintInfo
}

// argOperand is one tainted value reaching a positional argument slot: its taint
// state and the SourceVar to report in a Flow ("" for an inline source expression
// that binds no variable).
type argOperand struct {
	ti        taintInfo
	sourceVar string
}

// namesArguments are the languages whose calls can name a parameter.
var namesArguments = map[string]*regexp.Regexp{
	"python": equalsArg, "kotlin": equalsArg, "scala": equalsArg,
	"csharp": colonArg, "php": colonArg, "ruby": colonArg, "swift": colonArg, "dart": colonArg,
}

var (
	equalsArg = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=[^=>]`)
	colonArg  = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*:(?:[^:]|$)`)
)

// byParameter returns the arguments of a call as they are written and, if some are given by
// the name of a parameter that stands elsewhere, those once more at its place: f(t=v, s="a")
// for `def f(s, t)`.
func byParameter(lang string, info taint.SinkArgInfo, sum *funcSummary) []taint.SinkArgInfo {
	form := namesArguments[lang]
	if form == nil || len(sum.params) == 0 {
		return []taint.SinkArgInfo{info}
	}
	vars, texts := make([][]string, len(sum.params)), make([][]string, len(sum.params))
	moved := false
	put := func(at int, v []string, a string) {
		vars[at], texts[at], moved = append(vars[at], v...), append(texts[at], a), true
	}
	for i, a := range info.PositionalArgs {
		m := form.FindStringSubmatch(a)
		if m == nil || i >= len(info.PositionalVars) {
			continue
		}
		at := slices.Index(sum.params, m[1])
		if at < 0 || at == i {
			continue
		}
		a = strings.TrimLeft(a[strings.Index(a, m[1])+len(m[1]):], " \t\r\n=:")
		if lang == "ruby" && strings.TrimSpace(a) == "" {
			a = m[1] // Ruby's run(cmd:) hands over the variable cmd
		}
		v := info.PositionalVars[i]
		if !containsWord(a, m[1]) { // the name is the parameter's, no variable
			v = slices.DeleteFunc(slices.Clone(v), func(name string) bool { return name == m[1] })
		}
		put(at, v, a)
	}
	for name, value := range info.KeywordArgs { // written with =
		if at := slices.Index(sum.params, name); at >= 0 && form == equalsArg {
			put(at, info.KeywordVars[name], value)
		}
	}
	if !moved {
		return []taint.SinkArgInfo{info}
	}
	args := make([]string, len(texts))
	for i := range texts {
		args[i] = strings.Join(texts[i], ", ")
	}
	named := info
	named.PositionalVars, named.PositionalArgs = vars, args
	return []taint.SinkArgInfo{info, named}
}

// argOperands returns every tainted value reaching positional slot argIdx of a
// call: the tainted VARIABLES in that slot, followed by an inline catalog SOURCE
// used directly in the slot (F1 composed with the interprocedural pass — a thin
// handler that calls a helper with req.query.id / $_GET['c'] inline). The inline
// source carries the sanitizer classes cleared by any sanitizer wrapping it at the
// call site. Order is deterministic: extractor slot order, then the inline source.
func (e *StructuralEngine) argOperands(lang string, info taint.SinkArgInfo, argIdx int, tainted map[string]taintInfo, srcLine int, summaries map[string]*funcSummary) []argOperand {
	var out []argOperand
	if argIdx < len(info.PositionalVars) {
		for _, v := range info.PositionalVars[argIdx] {
			if ti, ok := tainted[v]; ok {
				out = append(out, argOperand{ti: ti, sourceVar: v})
			}
		}
	}
	if argIdx < len(info.PositionalArgs) {
		if ti, ok := e.outsideIn(lang, info.PositionalArgs[argIdx], srcLine, summaries); ok {
			out = append(out, argOperand{ti: ti, sourceVar: ""})
		}
	}
	return out
}

// inlineOperandName returns a synthetic, collision-free variable name for the
// inline source in positional slot i. The NUL prefix cannot appear in any real
// extracted identifier, so it never shadows a program variable.
func inlineOperandName(i int) string { return "\x00inline" + strconv.Itoa(i) }

// inlineSourceOperands finds, per positional argument slot of a sink call, a
// catalog source used directly in that slot (F1: sink(source())). It returns the
// operands keyed by their synthetic variable name, each carrying the sanitizer
// classes cleared by any sanitizer wrapping the source at the call site (so a
// wrapped source — os.system(shlex.quote(source())) — is correctly suppressed).
// srcLine is the statement's line (source and sink coincide for an inline flow).
func (e *StructuralEngine) inlineSourceOperands(lang string, info taint.SinkArgInfo, srcLine int, summaries map[string]*funcSummary) map[string]inlineOperand {
	var out map[string]inlineOperand
	add := func(slot int, argText string, ti taintInfo) {
		if out == nil {
			out = map[string]inlineOperand{}
		}
		name := inlineOperandName(slot)
		out[name] = inlineOperand{name: name, slot: slot, vector: strings.HasPrefix(strings.TrimSpace(argText), "["), info: ti}
	}
	for slot, argText := range info.PositionalArgs {
		if ti, ok := e.outsideIn(lang, argText, srcLine, summaries); ok {
			add(slot, argText, ti)
		}
	}
	if len(info.PositionalArgs) == 0 { // Go
		for slot, argText := range info.ArgTexts {
			if ti, ok := e.returnedInto(argText, summaries); ok {
				add(slot, argText, ti)
			}
		}
	}
	return out
}

// outsideIn is the value from outside that stands in an argument itself: a source, or what a
// function returns there.
func (e *StructuralEngine) outsideIn(lang, code string, line int, summaries map[string]*funcSummary) (taintInfo, bool) {
	returned, found := e.returnedInto(code, summaries)
	arg := commandArgument(lang, code)
	src, cleared, ok := e.scanInlineSource(lang, code, arg)
	if !ok {
		return returned, found
	}
	if len(cleared) > 0 && lang != "shell" {
		cleared = e.sourcesCleared(lang, code, arg) // of every source in it, not only the first
	}
	ti := taintInfo{src: src, srcLine: line, cleared: cleared, whole: writesWholeRequest(lang, code)}
	ti.open = opensAsFilter(code, ti.whole, requestObject.MatchString)
	if e.TrackCommandLinePaths && src.Kind == taint.SourceArgv {
		ti.nonArgvSource = e.inlineNonArgv(lang, code)
	}
	if found {
		ti = e.weakMerge(ti, returned)
	}
	return ti, true
}

// returnedInto is the value from outside that a function of the project returns right into
// an argument: execute(query()), also as a part of a text (#1584).
func (e *StructuralEngine) returnedInto(code string, summaries map[string]*funcSummary) (taintInfo, bool) {
	if len(summaries) == 0 || !strings.Contains(code, "(") {
		return taintInfo{}, false
	}
	var out taintInfo
	found := false
	for _, c := range topLevelCalls(code) {
		var ti taintInfo
		ok := false
		if sum := resolveLocalCallee(c.callee, summaries); sum != nil {
			if ok = sum.returnsSource != nil; ok {
				ti = sum.returnsSource.fromGetter(sum.name)
			}
		} else if handsOn([]string{c.callee}) {
			ti, ok = e.returnedInto(c.codeArgs, summaries)
		}
		if ok && found {
			out = e.weakMerge(out, ti)
		} else if ok {
			out, found = ti, true
		}
	}
	return out, found
}

// atItsPlace puts the value that matters to its place among the arguments, if a Python call
// gives it by name: execute(operation=q) is execute(q).
func atItsPlace(lang string, sink *taint.Sink, info taint.SinkArgInfo) taint.SinkArgInfo {
	slot := sinkValueSlot[sink.Call]
	if lang != "python" || len(info.KeywordArgs) == 0 {
		return info
	}
	if sink.VulnClass == taint.VulnSQLInjection {
		for name := range info.KeywordArgs {
			if boundNames[name] {
				info.ArgCount++ // execute("a = %s", params=(v,)) is execute("a = %s", (v,)) (#1585)
			}
		}
	}
	if len(info.PositionalArgs) != slot {
		return info
	}
	for _, name := range sinkValueKeyword[sink.Call] {
		value, given := info.KeywordArgs[name]
		if !given {
			continue
		}
		info.PositionalArgs = append(slices.Clone(info.PositionalArgs), value)
		info.PositionalVars = append(slices.Clone(info.PositionalVars), info.KeywordVars[name])
		if slices.Contains(info.FixedServerNames, name) {
			info.FixedServer = append(slices.Clone(info.FixedServer), slot)
		}
		info.ArgCount++
		if slot == 0 {
			info.FirstArgTainted = len(info.KeywordVars[name]) > 0
		}
		info.KeywordArgs, info.KeywordVars = maps.Clone(info.KeywordArgs), maps.Clone(info.KeywordVars)
		delete(info.KeywordArgs, name)
		delete(info.KeywordVars, name)
		return info
	}
	return info
}

// withInlineOperands returns a copy of info augmented with the inline source
// operands: their synthetic names are added to TaintedArgVars, and a non-vector
// source in the first positional slot sets FirstArgTainted (so a gated sink —
// subprocess/exec/printf/sh — treats the tainted first argument as dangerous just
// as it would for a tainted variable). TaintedArgVars is re-sorted so the sink
// loop's first-match choice stays deterministic regardless of map iteration.
// firstArgTaintFromState narrows FirstArgTainted from "the first argument
// contains a variable" to "the first argument contains a TAINTED one".
//
// The extractors set the flag from the argument's text, before any taint state
// exists, so `cursor.execute(sql, (user,))` with `sql = "... WHERE a = ?"`
// counted as taint in the SQL string: `sql` is a variable. The parameterised
// query -- the safe form sinkArgShapeDangerous exists to recognise -- was
// reported as an injection whenever the SQL was held in a variable rather than
// written inline, which is how it is usually written. Here the state is known:
// the flag stays set only if a variable in the first positional slot is tainted
// now, or a source is used directly in that slot.
//
// It never raises the flag, and it leaves alone an extractor that set the flag
// without recording the slot's variables, so it can only take a false positive
// away where the first argument is provably untainted.
//
// Python and Java, and SQL in Ruby, because "first" is not the same slot everywhere: the
// Clojure extractor sets the flag for jdbc/query's SQL argument, which follows
// the db handle, and slot 0 there is the handle. Java was widened when its JDBC
// sinks were judged on the SQL argument: `jt.queryForMap(SQL, request.getX())`
// had the flag set because the constant SQL is a variable. Other languages
// whose extractors mean positional slot 0 may have the same false positive;
// each needs measuring before it is widened.
func firstArgTaintFromState(info taint.SinkArgInfo, tainted map[string]taintInfo, inline map[string]inlineOperand) taint.SinkArgInfo {
	if !info.FirstArgTainted || len(info.PositionalVars) == 0 || len(info.PositionalVars[0]) == 0 {
		return info
	}
	for _, v := range info.PositionalVars[0] {
		if _, ok := tainted[v]; ok {
			return info
		}
	}
	for _, op := range inline {
		if op.slot == 0 && !op.vector {
			return info
		}
	}
	info.FirstArgTainted = false
	return info
}

// slotTaintedInState reports whether positional argument slot holds a
// variable the taint state marks, or an inline source.
func slotTaintedInState(info taint.SinkArgInfo, slots []int, tainted map[string]taintInfo, inline map[string]inlineOperand) bool {
	for _, v := range slotVars(info, slots, inline) {
		if _, ok := tainted[v]; ok {
			return true
		}
		if _, ok := inline[v]; ok {
			return true
		}
	}
	return false
}

func withInlineOperands(info taint.SinkArgInfo, inline map[string]inlineOperand) taint.SinkArgInfo {
	out := info
	out.TaintedArgVars = append([]string(nil), info.TaintedArgVars...)
	for name, op := range inline {
		out.TaintedArgVars = append(out.TaintedArgVars, name)
		if op.slot == 0 && !op.vector {
			out.FirstArgTainted = true
		}
	}
	sortStrings(out.TaintedArgVars)
	return out
}

// scanInlineSource walks an argument expression (code view, literals blanked)
// outermost-first and returns the first catalog source reachable in it, together
// with the sanitizer classes cleared on the path from the expression root down to
// that source. A sanitizer call wrapping the source contributes its classes to
// the cleared set, so os.system(shlex.quote(source())) is suppressed for command
// injection while a bare os.system(source()) fires. Precedence mirrors
// resolveSource: top-level calls (recursed), then attribute chains, then bare
// identifiers (PHP superglobals). Nesting is respected by recursing only into a
// call's own arguments, so a source is never matched outside the sanitizer that
// wraps it.
func (e *StructuralEngine) scanInlineSource(lang, code string, arg quoteArgument) (taint.Source, map[taint.VulnClass]bool, bool) {
	if lang == "shell" {
		return e.scanShellInlineSource(lang, code)
	}
	if lang == "clojure" {
		return e.scanClojureInlineSource(lang, code)
	}
	for _, c := range topLevelCalls(code) {
		// The call itself may be a source (request.args.get(...), r.FormValue(...)).
		if s, ok := e.sourceCalled(lang, calledIn(lang, code, c)); ok {
			return s, map[taint.VulnClass]bool{}, true
		}
		// Otherwise recurse into the call's arguments; a wrapping sanitizer clears
		// the inner source's classes.
		if s, cleared, ok := e.scanInlineSource(lang, c.codeArgs, arg.inside(c)); ok {
			for _, class := range e.argumentSanitizers(lang, c, arg) {
				cleared[class] = true
			}
			return s, cleared, true
		}
	}
	// Attribute-source used directly (req.query, request.args).
	for _, ch := range dottedChains(code) {
		if s, ok := e.sourceRead(lang, ch); ok {
			return s, map[taint.VulnClass]bool{}, true
		}
	}
	// Bare-identifier source (PHP superglobal read: _GET['c']).
	for _, id := range freeIdentifiers(langPython, code) {
		if s, ok := e.sourceRead(lang, id); ok {
			return s, map[taint.VulnClass]bool{}, true
		}
	}
	return taint.Source{}, nil, false
}

// sourcesCleared returns the sanitizer classes cleared on EVERY source in a
// binding's expression: the intersection over all sources reachable in it of
// the classes wrapped around each. One unwrapped source is enough to keep the
// assignee fully tainted (`int(source('a')) + source('b')`), and a sanitizer
// beside the source rather than around it clears nothing. An expression the
// extractor could not carry (Expr == "") clears nothing.
func (e *StructuralEngine) sourcesCleared(lang, expr string, arg quoteArgument) map[taint.VulnClass]bool {
	var out map[taint.VulnClass]bool
	e.walkInlineSources(lang, expr, arg, func(_ taint.Source, cleared map[taint.VulnClass]bool) {
		if out == nil {
			out = make(map[taint.VulnClass]bool, len(cleared))
			for class := range cleared {
				out[class] = true
			}
			return
		}
		for class := range out {
			if !cleared[class] {
				delete(out, class)
			}
		}
	})
	if out == nil {
		return map[taint.VulnClass]bool{}
	}
	return out
}

// walkInlineSources visits every catalog source reachable in an expression,
// each with the sanitizer classes cleared on its own path from the expression
// root. It is scanInlineSource without the first-match cut: a binding needs
// all of its sources to decide what is cleared, a sink argument needs one.
// Shell expansions never reach a binding this way (the shell extractor has
// its own assignment model), so shell is not walked.
func (e *StructuralEngine) walkInlineSources(lang, code string, arg quoteArgument, visit func(taint.Source, map[taint.VulnClass]bool)) {
	if lang == "shell" {
		return
	}
	if lang == "clojure" {
		e.walkClojureInlineSources(lang, code, visit)
		return
	}
	calls, rest := topLevelCallsRest(code)
	for _, c := range calls {
		if s, ok := e.sourceCalled(lang, calledIn(lang, code, c)); ok {
			visit(s, map[taint.VulnClass]bool{})
			continue
		}
		wrapping := e.argumentSanitizers(lang, c, arg)
		e.walkInlineSources(lang, c.codeArgs, arg.inside(c), func(s taint.Source, cleared map[taint.VulnClass]bool) {
			for _, class := range wrapping {
				cleared[class] = true
			}
			visit(s, cleared)
		})
	}
	// Attribute-source and bare-identifier reads outside the calls: chains
	// inside a call were already visited on the call's path, with its wrapping.
	for _, ch := range dottedChains(rest) {
		if s, ok := e.sourceRead(lang, ch); ok {
			visit(s, map[taint.VulnClass]bool{})
		}
	}
	for _, id := range freeIdentifiers(langPython, rest) {
		if s, ok := e.sourceRead(lang, id); ok {
			visit(s, map[taint.VulnClass]bool{})
		}
	}
}

// scanClojureInlineSource is scanInlineSource for Clojure: the first source
// form reachable in the expression, outermost-first, with the classes of the
// sanitizer heads wrapping it.
func (e *StructuralEngine) scanClojureInlineSource(lang, code string) (taint.Source, map[taint.VulnClass]bool, bool) {
	var (
		found   taint.Source
		cleared map[taint.VulnClass]bool
		ok      bool
	)
	e.walkClojureInlineSources(lang, code, func(s taint.Source, cl map[taint.VulnClass]bool) {
		if !ok {
			found, cleared, ok = s, cl, true
		}
	})
	return found, cleared, ok
}

// walkClojureInlineSources is walkInlineSources over Clojure forms. A list
// form's head is the call: a keyword head `(:params req)` or a source symbol
// `(System/getenv …)` IS the source; any other head is a call whose arguments
// are walked with the head's sanitizer classes added to the wrapping, so
// `(Integer/parseInt (:params req))` reaches the source with command
// injection cleared and `(str "x" (:params req))` reaches it with nothing
// cleared. A bare symbol read that is itself a catalog source
// (`*command-line-args*`) is visited as-is. Keywords inside a vector or map
// literal are keys, not accesses, and are not visited (see
// clojureCollectExpr); the forms nested in a literal still are.
func (e *StructuralEngine) walkClojureInlineSources(lang, code string, visit func(taint.Source, map[taint.VulnClass]bool)) {
	bytes := []byte(code)
	for _, f := range parseClojureForms(bytes, 0, len(bytes)) {
		e.walkClojureInlineForm(lang, bytes, f, nil, visit)
	}
}

func (e *StructuralEngine) walkClojureInlineForm(lang string, code []byte, f clojureForm, wrapping []taint.VulnClass, visit func(taint.Source, map[taint.VulnClass]bool)) {
	emit := func(s taint.Source) {
		cleared := make(map[taint.VulnClass]bool, len(wrapping))
		for _, class := range wrapping {
			cleared[class] = true
		}
		visit(s, cleared)
	}
	if f.delim == 0 {
		atom := clojureAtomText(code, f)
		if atom == "" || strings.HasPrefix(atom, ":") {
			return
		}
		if s, ok := e.sourceForChain(lang, atom); ok {
			emit(s)
		}
		return
	}
	if f.delim != '(' || len(f.children) == 0 {
		for _, ch := range f.children {
			if ch.delim != 0 {
				e.walkClojureInlineForm(lang, code, ch, wrapping, visit)
			}
		}
		return
	}
	head := clojureAtomText(code, f.children[0])
	if strings.HasPrefix(head, ":") {
		if s, ok := e.sourceForChain(lang, head); ok {
			emit(s)
		} else if s, ok := e.sourceForChain(lang, strings.TrimPrefix(head, ":")); ok {
			emit(s)
		}
		return
	}
	if s, ok := e.sourceForChain(lang, clojureNormalizeCallee(head)); ok {
		emit(s)
		return
	}
	inner := append(append([]taint.VulnClass(nil), wrapping...), e.sanitizerClasses(lang, clojureNormalizeCallee(head))...)
	for _, ch := range f.children[1:] {
		e.walkClojureInlineForm(lang, code, ch, inner, visit)
	}
}

// scanShellInlineSource is scanInlineSource for shell, whose sources are not
// calls but expansions: a positional / special parameter (`$1`, `$@`) or a
// CGI environment variable (`$QUERY_STRING`) written directly in an argument
// word. A command substitution `$(sanitizer "$1")` wrapping one clears the
// sanitizer's classes, mirroring the call-nesting rule of the other languages.
func (e *StructuralEngine) scanShellInlineSource(lang, code string) (taint.Source, map[taint.VulnClass]bool, bool) {
	rest := code
	for _, sub := range shellCommandSubs(code) {
		if s, cleared, ok := e.scanShellInlineSource(lang, sub.inner); ok {
			for _, class := range e.sanitizerClasses(lang, sub.callee) {
				cleared[class] = true
			}
			return s, cleared, true
		}
		rest = strings.Replace(rest, sub.text, "", 1)
	}
	for _, m := range shellPositionalMarkers(rest) {
		if s, ok := e.cat.Source(lang, m); ok {
			return s, map[taint.VulnClass]bool{}, true
		}
	}
	for _, v := range shellNamedExpansions(rest) {
		if s, ok := e.cat.Source(lang, v); ok {
			return s, map[taint.VulnClass]bool{}, true
		}
	}
	return taint.Source{}, nil, false
}

// topLevelCalls returns the calls at the OUTERMOST nesting level of code (each
// with its argument text), skipping over a call's own arguments rather than
// recursing into them. Unlike extractCalls (which flattens every nested call for
// sink/sanitizer discovery), this preserves nesting so scanInlineSource can tell
// a source WRAPPED by a sanitizer from one that is not. Literals are already
// blanked, so no in-string paren confuses the scan.
func topLevelCalls(code string) []callChain {
	calls, _ := topLevelCallsRest(code)
	return calls
}

// topLevelCallsRest is topLevelCalls that also returns the expression with
// every top-level call (callee and arguments) blanked to spaces, so a caller
// can look for attribute-chain and bare-identifier sources OUTSIDE the calls
// without re-matching a chain that sits inside one.
func topLevelCallsRest(code string) (calls []callChain, rest string) {
	blanked := []byte(code)
	i, n := 0, len(code)
	for i < n {
		if !isIdentStart(code[i]) {
			i++
			continue
		}
		start := i
		for i < n && (isIdentPart(code[i]) || code[i] == '.') {
			i++
		}
		chain := code[start:i]
		j := i
		for j < n && (code[j] == ' ' || code[j] == '\t') {
			j++
		}
		if j >= n || code[j] != '(' {
			continue // an identifier/attribute read, not a call
		}
		codeArgs, end := balancedArgs(code, j)
		if callee := normalizeCallee(chain); callee != "" {
			calls = append(calls, callChain{callee: callee, codeArgs: codeArgs, rawArgs: codeArgs, start: start, end: end, argsStart: j + 1})
		}
		for k := start; k < end; k++ {
			blanked[k] = ' '
		}
		i = end // jump past the whole call: its args are NOT top-level
	}
	return calls, string(blanked)
}

// sanitizerClasses returns every vuln class a call neutralizes (by suffix match).
// A partial sanitizer's classes are left out: canonicalizing a path is not, on
// its own, a defence (see partial_sanitizer.go).
func (e *StructuralEngine) sanitizerClasses(lang, rawCall string) []taint.VulnClass {
	var out []taint.VulnClass
	for _, key := range suffixKeys(rawCall) {
		for _, class := range allVulnClasses {
			if e.cat.IsSanitizer(lang, key, class) && !e.cat.IsPartialSanitizer(lang, key, class) {
				out = append(out, class)
			}
		}
		if len(out) > 0 {
			return out // first matching suffix wins, like sink/source resolution
		}
	}
	return out
}

// sinkArgShapeDangerous applies the catalog's per-sink argument notes to decide
// whether a call site is a live sink given its (possibly inline-source-augmented)
// argument shape. The caller supplies the SinkArgInfo directly so an inline
// source used as an argument — sink(source()) — can set FirstArgTainted before
// this gate runs. A caller with no SinkArgInfo at all treats the sink as
// dangerous (never suppress on missing evidence); this function is only reached
// once such info exists.
func (e *StructuralEngine) sinkArgShapeDangerous(sink *taint.Sink, info taint.SinkArgInfo) bool {
	switch canonicalSuffix(sink.Call) {
	case "cursor.execute", "cursor.executemany", "connection.execute",
		"db.execute", "session.execute", "connection.query", "db.query",
		"pool.query", "sequelize.query",
		// Ruby ActiveRecord / raw-SQL: a placeholder query passes the tainted
		// value as a bind parameter (2nd+ positional) rather than interpolating it
		// into the SQL string (1st positional), e.g. `where("id = ?", id)`.
		"where", "find_by_sql", "exec_query", "execute",
		"delete_by", "destroy_by", "delete_all", "update_all", "Sequel.lit",
		"select_all", "select_one", "select_value", "select_rows",
		"pg.exec_params", "pg.async_exec_params",
		// Perl DBI: `$dbh->do("... ?", undef, $id)` and
		// `$dbh->prepare("... ?")` + bind pass the tainted value as a placeholder
		// bind argument (2nd+ positional), not interpolated into the SQL string
		// (1st positional). A bare `do`/`prepare` chain reduces to these suffixes.
		"dbh.do", "dbh.prepare", "dbh.selectrow_array",
		// Clojure jdbc: `(jdbc/query db ["… ?" v])` passes the tainted value in a
		// parameterized bind VECTOR (2nd positional after the db handle) rather than
		// concatenated into the SQL string; a `(str "… " v)` concat query interpolates
		// it into arg 0. The suffix key for `jdbc/query` / `next.jdbc/execute!` is the
		// whole symbol (no dots), so match those verbatim here.
		"jdbc/query", "jdbc/execute!", "next.jdbc/execute!",
		"clojure.java.jdbc/query", "clojure.java.jdbc/execute!",
		// Elixir Ecto raw SQL: `Repo.query("SELECT ... $1", [id])` passes the
		// tainted value as a bind parameter (2nd positional) instead of
		// interpolating it into the SQL string (1st positional). Safe only when
		// there is a 2nd+ positional arg AND the taint is not in the SQL string.
		"Repo.query", "Repo.query!",
		// Dart sqflite: `db.rawQuery("... ?", [id])` / `db.execute("... ?", [id])`
		// pass the tainted value as the arguments list (2nd positional) with a `?`
		// placeholder in the SQL string (1st positional) — the safe parameterized
		// form. A tainted value only in the SQL string (1st positional, no args
		// list) is the injection. Sink Calls are single-token (rawQuery/execute/…),
		// so canonicalSuffix keys on them directly. (`execute` is already a case
		// above, shared with the Ruby/DBI parameterized-query form.)
		"rawQuery", "rawInsert", "rawUpdate", "rawDelete",
		// Groovy groovy.sql.Sql: a parameterized query passes the bind values as a
		// list/varargs in the 2nd+ positional slot — `sql.rows("... = ?", [id])` /
		// `sql.executeQuery("... = ?", [id])` — rather than interpolating the tainted
		// value into the SQL string (1st positional). Matched on the method suffix.
		"rows", "executeQuery", "firstRow", "eachRow",
		// Go's database/sql binds parameters positionally after the query
		// string: db.Query("… WHERE id = $1", id). The driver binds id, so it is
		// the parameterized form — and its absence here made the standard safe
		// Go query a false positive. tp_sqlinjection.go stays a true positive
		// because it CONCATENATES into the query string, which puts the taint in
		// the first argument.
		"db.Query", "db.QueryContext", "db.QueryRow", "db.QueryRowContext",
		"db.Exec", "db.ExecContext",
		"tx.Query", "tx.QueryContext", "tx.QueryRow", "tx.QueryRowContext",
		"tx.Exec", "tx.ExecContext",
		// JavaScript drivers and ORMs that bind values after the SQL string:
		// Prisma's unsafe raw queries (`$queryRawUnsafe(sql, ...values)`),
		// TypeORM's `query(sql, parameters)` and pg-promise. (node-postgres is
		// recognized by its constructor; a bare client.query is also Apollo's
		// GraphQL client.)
		"$queryRawUnsafe", "$executeRawUnsafe",
		"dataSource.query", "AppDataSource.query", "manager.query",
		"entityManager.query", "queryRunner.query",
		"db.one", "db.many", "db.any", "db.none", "db.oneOrNone",
		"db.manyOrNone", "db.result":
		// A call with no arguments cannot receive SQL: `pstmt.executeQuery()`
		// runs what was prepared, and a tainted statement object was judged
		// where it was built (prepareStatement). Reading the receiver's taint
		// here reported every JDBC injection twice.
		if info.ArgCount == 0 && sink.VulnClass == taint.VulnSQLInjection {
			// (SQL only: Groovy's `"cmd ${x}".execute()` runs its receiver
			// as a command, and there a zero-argument call is the sink.)
			return false
		}
		// Parameterized query: the tainted value is passed as the params
		// argument (2nd positional), NOT interpolated into the SQL string
		// (1st positional). Safe only when there is more than one positional
		// argument AND the taint is not in the first argument.
		if info.ArgCount >= 2 && !info.FirstArgTainted {
			return false
		}
		return true
	case "spring_rest_client.exchange", "spring_rest_client.execute", "spring_rest_client.put", "spring_rest_client.delete",
		"RequestEntity.get", "RequestEntity.head", "RequestEntity.options", "RequestEntity.delete",
		"RequestEntity.post", "RequestEntity.put", "RequestEntity.patch", "Request.Builder.url":
		// The address comes first.
		return info.FirstArgTainted
	case "prepareStatement", "prepareCall", "addBatch", "executeUpdate",
		"queryForObject", "queryForList", "queryForMap", "queryForRowSet", "batchUpdate",
		// JPA's createNativeQuery(sql, resultClass) and JdbcTemplate.query(sql,
		// mapper, args...): the SQL is the first argument and nothing after it
		// is interpolated.
		"createNativeQuery", "jdbcTemplate.query", "jdbc.query", "jdbcTemplate.update", "jdbc.update",
		// Java HTTP clients (SSRF): the first argument is the request's
		// target. What follows is a URI template variable (encoded into the
		// URL, not the host), a request body or a response type, so a tainted
		// value there does not choose where the request goes.
		"get.uri", "post.uri", "put.uri", "patch.uri", "delete.uri", "head.uri",
		"options.uri", "method.uri", "newBuilder.uri", "HttpRequest.newBuilder",
		"getForEntity", "getForObject", "postForEntity", "postForObject", "postForLocation",
		"patchForObject", "headForHeaders", "optionsForAllow", "restTemplate.exchange",
		"client.target", "newClient.target", "HttpClient.create", "Jsoup.connect",
		"HttpGet", "HttpPost", "HttpPut", "HttpPatch", "HttpDelete", "HttpHead", "build.target",
		// Java expression languages and Handlebars: the expression or template
		// is the first argument. The context, root or variable map after it is
		// data the expression reads, never parsed.
		"spel_parser.parseExpression", "SpelExpressionParser.parseExpression", "spel_parser.parseRaw",
		"Ognl.getValue", "Ognl.setValue", "Ognl.parseExpression",
		"MVEL.eval", "MVEL.evalToString", "MVEL.executeExpression", "MVEL.compileExpression",
		"handlebars.compileInline",
		// Java XML parsers (XXE): the document is the first argument. A
		// SAX handler or a system ID after it is not parsed as XML.
		"xml_dom_builder.parse", "newDocumentBuilder.parse",
		"xml_sax_parser.parse", "newSAXParser.parse", "getXMLReader.parse",
		"xml_stax_factory.createXMLStreamReader", "xml_stax_factory.createXMLEventReader",
		"newInstance.createXMLStreamReader", "newInstance.createXMLEventReader",
		"newFactory.createXMLStreamReader", "newFactory.createXMLEventReader",
		// libxmljs with noent (XXE): the document is the first argument; the
		// second is the options object.
		"xxe_noent_parser.parse":
		// JDBC and Spring JdbcTemplate: the SQL string is the first argument;
		// everything after it is bind parameters or a row mapper, which is
		// the safe parameterized form. A zero-argument executeUpdate() runs a
		// statement prepared -- and judged -- earlier.
		return info.FirstArgTainted
	case "subprocess.run", "subprocess.call", "subprocess.Popen",
		// check_output takes the same (args-vector | string, shell=) shape as
		// its siblings and was simply missing from this list, so
		// `subprocess.check_output(["git", "log", tainted])` — a safe argv exec
		// — reported a command injection while the identical call through
		// subprocess.run did not. Found on httpie, where it is the only taint
		// finding in the repository and is not an injection.
		"subprocess.check_output",
		// child_process.execFile is deliberately NOT here. It looks like spawn's
		// shape — (file, args[]), no shell — but adding it measurably traded a
		// false positive for a false NEGATIVE: `execFile("sh", ["-c", tainted])`
		// runs a shell as the program, and the exemption silenced it. The same
		// hole exists for the spawn entry above and predates this list; it is
		// left alone rather than widened, because a missed injection costs more
		// than a reported safe call.
		"child_process.spawn",
		// Go's exec.Command takes (program, args...) — an arg vector by
		// construction, never a shell unless the program is one. Its absence
		// here made `exec.Command("ls", "-la", dir)` with a tainted dir a false
		// positive, which is the standard safe form in every Go service.
		// tp_cmdinjection.go stays a true positive because it runs
		// exec.Command("sh", "-c", …) — caught by the ShellProgram guard below.
		"exec.Command", "exec.CommandContext":
		// An arg-vector exec (list/array first arg) without shell=True is safe.
		// We approximate "arg vector" as: shell not True and the first argument
		// is not a bare tainted string (FirstArgTainted false means the command
		// is a list literal or constant). shell=True always re-arms it.
		if info.ShellTrue {
			return true
		}
		// …unless the PROGRAM is itself a shell. The exemption rests on the
		// premise that a tainted value passed as its own argv element is never
		// parsed by a shell, and `run(["sh", "-c", cmd])` is exactly how that
		// premise fails — it is also the ordinary way a command line is executed
		// through an argv-taking API. Measured before this guard: five of six
		// shell-program injections across subprocess.* and spawn were silenced,
		// which is the classic injection the exemption was never meant to cover.
		if info.ShellProgram {
			return true
		}
		if !info.FirstArgTainted {
			return false
		}
		return true
	case "printf", "vprintf":
		// C/C++ format-string sink (CWE-134): the vulnerability is a TAINTED FORMAT
		// STRING — `printf(user)` — not a tainted VALUE with a fixed format —
		// `printf("%s", user)`, which is SAFE. For printf the format is the first
		// argument, so danger requires the taint to be in arg 0. A fixed format
		// literal (arg 0 is a string literal, blanked in the code view) leaves
		// FirstArgTainted false and is correctly suppressed. (Shell uses `printf`
		// as a %q SANITIZER, not a sink, so it never resolves here for shell.)
		return info.FirstArgTainted
	case "sh", "bash":
		// Two sink families share the `sh`/`bash` key:
		//   - The shell/bash INTERPRETER `sh -c "$user"` / `bash -c "$user"`, a
		//     command-injection sink where a tainted string is run as a command
		//     line. The extractor flags `-c` via ShellTrue; a bare `bash script.sh`
		//     (running a file) carries no `-c` and is not a sink.
		//   - The Jenkins pipeline `sh("cmd ${x}")` / `bat("cmd ${x}")` STEP, whose
		//     sole (first) argument IS the command line executed by a shell — so a
		//     tainted first argument is command injection regardless of any `-c`.
		// Firing on ShellTrue OR a tainted first argument covers both without a
		// language discriminator: a quoted/validated shell file invocation leaves
		// both false and is still suppressed.
		return info.ShellTrue || info.FirstArgTainted
	case "xpath", "etree.XPath", "etree.XPathEvaluator", "elementpath.Selector",
		// Java: XPath.evaluate(expression, item) and XPath.compile(expression).
		"xpath_object.evaluate", "xpath_object.compile":
		// The query is the first argument. XPath variables are passed as
		// keywords -- `root.xpath("//u[@id=$id]", id=v)` -- and bound by the
		// engine, never parsed as XPath, so a taint that reaches only them is
		// the safe parameterized form.
		return info.FirstArgTainted
	case "http.ServeFile":
		// ServeFile(w, r, name): the request is an argument, so it is tainted
		// on every call; only a tainted NAME is a traversal.
		return positionalSlotTainted(info, 2)
	case "elementpath.select", "elementpath.iter_select":
		// select(root, path, ...): the document is arg 0 and may well be
		// user-supplied XML; the injection is a tainted PATH, arg 1.
		return positionalSlotTainted(info, 1)
	case "make_response", "HttpResponse":
		// The body is the first positional argument, or the first element of
		// a (body, status, headers) tuple; a tainted header is not XSS.
		return responseBodyTainted(info)
	case "setTimeout", "setInterval":
		// A timer runs its first argument as CODE only when that argument is a
		// string. A function literal is the ordinary form -- the callback body
		// reads tainted variables all the time, and the extractor lists them as
		// arguments of the timer call because textually they are -- and it
		// compiles nothing. The catalog note says "only when the first argument
		// is a string, not a function"; this is where that is enforced.
		return info.FirstArgTainted && !firstArgIsFunctionLiteral(info)
	default:
		return true
	}
}

// responseBodyTainted reports whether a tainted variable is in a response
// constructor's body argument.
func responseBodyTainted(info taint.SinkArgInfo) bool {
	if len(info.PositionalArgs) == 0 {
		return false
	}
	body := strings.TrimSpace(info.PositionalArgs[0])
	if strings.HasPrefix(body, "(") {
		body = firstTupleElement(body[1:])
	}
	for _, id := range identRe.FindAllString(body, -1) {
		if slices.Contains(info.TaintedArgVars, id) {
			return true
		}
	}
	return false
}

// firstTupleElement returns the text of a tuple's first element, given the
// text after its opening parenthesis.
func firstTupleElement(s string) string {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return s[:i]
			}
			depth--
		case ',':
			if depth == 0 {
				return s[:i]
			}
		}
	}
	return s
}

var identRe = regexp.MustCompile(`[A-Za-z_]\w*`)

// positionalSlotTainted reports whether a tainted variable is read in the
// given positional argument slot of the call.
func positionalSlotTainted(info taint.SinkArgInfo, slot int) bool {
	if slot >= len(info.PositionalVars) {
		return false
	}
	for _, v := range info.PositionalVars[slot] {
		if slices.Contains(info.TaintedArgVars, v) {
			return true
		}
	}
	return false
}

// firstArgIsFunctionLiteral reports whether the code view of the first
// positional argument is a JavaScript function expression: `function (…) {`,
// `async function`, `async (…) =>`, `(…) =>`, or `x =>`.
func firstArgIsFunctionLiteral(info taint.SinkArgInfo) bool {
	if len(info.PositionalArgs) == 0 {
		return false
	}
	arg := strings.TrimSpace(info.PositionalArgs[0])
	arg = strings.TrimPrefix(arg, "async")
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "function") {
		return true
	}
	return jsArrowHeadRe.MatchString(arg)
}

var jsArrowHeadRe = regexp.MustCompile(`^(?:\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>`)

// namedIn are the names that a call can have to do with, for one that hands over no variable
// as far as nox can tell: those in its receiver, or anywhere in its arguments, also within a
// text. What else the statement reads doesn't matter to it (#1582). A call that something is
// chained to, pool("a").query(v), can have to do with all of them.
func namedIn(call, text string, names []string) []string {
	if strings.TrimSpace(text) == "" {
		return names // nothing is known, or the receiver holds it all
	}
	var out []string
	for _, name := range names {
		if containsWord(text, name) || containsWord(call, name) {
			out = append(out, name)
		}
	}
	return out
}

// getsArgv reports a call whose command is what a function of the project returns, if that is
// always a list which starts a fixed program (#1567).
func getsArgv(info taint.SinkArgInfo, summaries map[string]*funcSummary) bool {
	if shell, given := info.KeywordArgs["shell"]; len(info.PositionalArgs) == 0 || given && strings.TrimSpace(shell) != "False" {
		return false
	}
	code := strings.TrimSpace(info.PositionalArgs[0])
	calls := topLevelCalls(code)
	if len(calls) != 1 || calls[0].start != 0 || calls[0].end != len(code) {
		return false
	}
	sum := ownFunction("", calls[0].callee, summaries)
	return sum != nil && sum.returnsArgv
}

// fixedQuery reports a query of Python whose text is a literal. The connection it runs on is
// no part of the text, whoever chose the database (#1566). In other languages the text can
// hang on the object: cmd.CommandText = q.
func fixedQuery(lang string, sink *taint.Sink, info taint.SinkArgInfo) bool {
	return lang == "python" && sink.VulnClass == taint.VulnSQLInjection && info.FirstLiteral && strings.HasSuffix(sink.Call, ".execute")
}

// rubyText reports a call of Ruby that takes its SQL text only from its own arguments, and not
// from the relation or the connection it runs on. The lines of two <<~SQL in one call are
// not among them (ruby_heredoc.go), so such a call is judged as before. One without arguments is a copy (sharedstate.go).
func rubyText(lang string, sink *taint.Sink, info taint.SinkArgInfo) bool {
	return lang == "ruby" && sink.VulnClass == taint.VulnSQLInjection &&
		!slices.ContainsFunc(info.PositionalArgs, func(arg string) bool { return strings.Contains(arg, "<<") })
}

// statementCall is one call of a statement. earlier says that another one of the same
// function stands behind it.
type statementCall struct {
	name           string
	args           taint.SinkArgInfo
	known, earlier bool
}

// callsOf are the calls of a statement with these names, each once and with its own
// arguments; of several calls of one function, the last one first.
func callsOf(st *taint.Statement, names []string) []statementCall {
	out := make([]statementCall, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		args, known := lookupSinkArg(st, name)
		earlier := args.Earlier
		args.Earlier = nil
		out = append(out, statementCall{name: name, args: args, known: known})
		for i := range earlier {
			out = append(out, statementCall{name: name, args: earlier[i], known: true, earlier: true})
		}
	}
	return out
}

// cleaned reports whether a cleaning call in the statement is given v. For an earlier call,
// its own arguments have to show that.
func (c *statementCall) cleaned(last, ever map[string]map[taint.VulnClass]bool, v string, class taint.VulnClass) bool {
	if !c.earlier {
		return last[v][class]
	}
	return ever[v][class] && len(c.args.PositionalArgs)+len(c.args.ArgTexts)+len(c.args.KeywordArgs) > 0
}

// lookupSinkArg finds the SinkArgInfo for rawCall on st, matching by suffix so
// the extractor's full-chain key resolves against the canonical sink call.
func lookupSinkArg(st *taint.Statement, rawCall string) (taint.SinkArgInfo, bool) {
	if st.SinkArgs == nil {
		return taint.SinkArgInfo{}, false
	}
	if info, ok := st.SinkArgs[rawCall]; ok {
		return info, true
	}
	for _, key := range suffixKeys(rawCall) {
		if info, ok := st.SinkArgs[key]; ok {
			return info, true
		}
	}
	return taint.SinkArgInfo{}, false
}

// canonicalSuffix returns the shortest catalog-facing suffix used to key the
// argument-shape switch (the last two dotted segments, e.g. cursor.execute).
func canonicalSuffix(call string) string {
	keys := suffixKeys(call)
	// Prefer a two-segment suffix when present (obj.method); otherwise the whole.
	for _, k := range keys {
		if dots(k) == 1 {
			return k
		}
	}
	return call
}

// dots counts the '.' separators in s.
func dots(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			n++
		}
	}
	return n
}

// allVulnClasses is every class, taken from the catalog package so a class
// added there is never missing here.
var allVulnClasses = taint.AllVulnClasses()

// sortFlows orders flows deterministically by sink line, then source line, then
// sink call — matching the foundation stub's ordering so downstream consumers
// see one stable order regardless of which engine produced the flows.
func sortFlows(flows []taint.Flow) {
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

// suppression builds the record of a flow the engine refused to report.
//
// One constructor rather than a literal at each drop site, so every suppression
// carries the same fields. A record missing its location or class is one nobody
// can check, and the sites that build these are the sites least likely to be
// looked at again.
func suppression(lang string, unit *taint.Unit, st *taint.Statement, sink *taint.Sink,
	rawCall, sourceVar, reason string) taint.Suppression {
	return taint.Suppression{
		Sink:      sink.Call,
		RuleID:    sink.RuleID,
		SinkCall:  rawCall,
		SinkLine:  st.Line,
		FilePath:  unit.FilePath,
		FuncName:  unit.FuncName,
		Language:  lang,
		SourceVar: sourceVar,
		Class:     string(sink.VulnClass),
		Reason:    reason,
	}
}

// weakMerge is the state after a conditional assignment: the variable holds
// either the old value or the new one. It stays tainted from the old source,
// and a class counts as cleared only if BOTH paths cleared it -- a sanitizer
// that may not have run neutralises nothing.
func (e *StructuralEngine) weakMerge(old, updated taintInfo) taintInfo {
	merged := cloneTaintInfo(old)
	cleared := map[taint.VulnClass]bool{}
	for class, ok := range old.cleared {
		if ok && updated.cleared[class] {
			cleared[class] = true
		}
	}
	merged.cleared = cleared
	merged.checkedAt = map[taint.VulnClass][]lineSpan{}
	for class := range cleared {
		a, inOld := old.checkedAt[class]
		b, inNew := updated.checkedAt[class]
		switch {
		case inOld && inNew:
			merged.checkedAt[class] = both(a, b)
		case inOld:
			merged.checkedAt[class] = a
		case inNew:
			merged.checkedAt[class] = b
		}
	}
	// Either value may be the one that reaches the sink; the one built into
	// SQL text is.
	merged.sqlBuilt = old.sqlBuilt || updated.sqlBuilt
	merged.throughCall = old.throughCall || updated.throughCall
	if e.TrackCommandLinePaths && (old.src.Kind == taint.SourceArgv || old.src.Kind == SourceParameter) {
		merged.nonArgvSource = cmp.Or(old.nonArgvSource, updated.nonArgv())
		merged.param = cmp.Or(old.param, updated.parameter())
	}
	return merged
}

// extractUnitsFn is extractUnits, swappable so a test can make it panic.
var extractUnitsFn = extractUnitsAt

// extractPanics are the files whose extraction panicked and was abandoned.
var extractPanics struct {
	mu    sync.Mutex
	paths []string
}

// ExtractPanics reports how often extraction has panicked in this process, for
// ExtractPanicsSince.
func ExtractPanics() int {
	extractPanics.mu.Lock()
	defer extractPanics.mu.Unlock()
	return len(extractPanics.paths)
}

// ExtractPanicsSince reports on how many files extraction has panicked since
// ExtractPanics returned before, so a caller can surface the loss rather than hide
// it. A file read by several analyzers, or again, is one.
func ExtractPanicsSince(before int) int {
	extractPanics.mu.Lock()
	defer extractPanics.mu.Unlock()
	files := map[string]bool{}
	for _, p := range extractPanics.paths[before:] {
		files[p] = true
	}
	return len(files)
}

// slotVars returns the variables, and inline sources, in these argument slots.
func slotVars(info taint.SinkArgInfo, slots []int, inline map[string]inlineOperand) []string {
	var out []string
	for _, slot := range slots {
		if slot < len(info.PositionalVars) {
			out = append(out, info.PositionalVars[slot]...)
		}
	}
	for name, op := range inline {
		if slices.Contains(slots, op.slot) {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// colonArgument is an argument given by the name of its parameter.
var colonArgument = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*:(?:[^:]|$)`)

// csharpValues are the names .NET gives the parameters that sinkValueSlot is about, by what
// can go wrong: DownloadFile(address: a, fileName: b) requests a and writes b.
var csharpValues = map[taint.VulnClass]map[string]bool{
	taint.VulnSSRF:          {"requestUri": true, "requestUriString": true, "address": true},
	taint.VulnPathTraversal: {"path": true, "physicalPath": true, "fileName": true},
	taint.VulnSQLInjection:  {"sql": true, "commandText": true},
}

// csharpValueSlot is where the argument for a slot stands, once some are given by name:
// F(contents: a, path: b). ok is false if that can't be told.
func csharpValueSlot(class taint.VulnClass, info taint.SinkArgInfo, slot int) (at int, ok bool) {
	named := false
	for i, arg := range info.PositionalArgs {
		if m := colonArgument.FindStringSubmatch(arg); m != nil {
			if csharpValues[class][m[1]] {
				return i, true
			}
			named = named || i <= slot
		}
	}
	return slot, !named
}

// ofExtensions is a call of an extension by its class: the client or the database comes first.
var ofExtensions = regexp.MustCompile(`(?:^|\.)(?:HttpClientJson|RelationalDatabaseFacade|RelationalQueryable)Extensions\.`)

// typeNamed is a type written as an argument: typeof(Order), rowType, o.GetType().
var typeNamed = regexp.MustCompile(`^\s*(?:typeof\s*\(.*|[\w.]*(?i:type)(?:\(\s*\))?)\s*$`)

// typeFirst reports whether the first argument may be the type of the rows: Query(typeof(Order), sql).
func typeFirst(info taint.SinkArgInfo) bool {
	args := info.PositionalArgs
	return len(args) > 1 && info.FirstArg != taint.FirstArgSQL && typeNamed.MatchString(args[0]) && !boundValues.MatchString(args[1])
}

// cacheNamed is a call on what is called a cache.
var cacheNamed = regexp.MustCompile(`(?i)cache\.\w+$`)

// sinkValueSlot is, for the sinks whose signatures are known, the positional
// argument that carries the dangerous value: the URL of an HTTP client call,
// the path of a file call. A tainted value elsewhere -- a header, the data
// written -- is not the vulnerability; `fs.writeFileSync(path, body)` with a
// downloaded body was reported as path traversal. A sink not listed keeps the
// any-argument rule.
var sinkValueSlot = map[string]int{
	// Paths: the first argument of the file calls.
	"fs.writeFile": 0, "fs.writeFileSync": 0, "fs.appendFile": 0, "fs.appendFileSync": 0,
	"fs.readFile": 0, "fs.readFileSync": 0, "fs.createReadStream": 0, "fs.createWriteStream": 0,
	"fs.promises.readFile": 0, "fs.promises.writeFile": 0, "fs.unlink": 0, "fs.unlinkSync": 0,
	"file_put_contents": 0, "file_get_contents": 0, "fopen": 0, "readfile": 0,
	"File.WriteAllText": 0, "File.ReadAllText": 0, "File.ReadAllBytes": 0, "File.Open": 0,
	"File.WriteAllTextAsync": 0, "File.WriteAllBytes": 0, "File.WriteAllBytesAsync": 0,
	"File.WriteAllLines": 0, "File.WriteAllLinesAsync": 0,
	"File.AppendAllText": 0, "File.AppendAllTextAsync": 0, "File.AppendAllLines": 0,
	"File.ReadAllTextAsync": 0, "PhysicalFile": 0, "PhysicalFileResult": 0, "FilePathResult": 0,
	"os.WriteFile": 0, "ioutil.WriteFile": 0, "os.OpenFile": 0, "os.Create": 0,
	// Java NIO and java.io: the path is the first argument, the data after it.
	"Files.write": 0, "Files.writeString": 0, "Files.newOutputStream": 0, "Files.newBufferedWriter": 0,
	"FileOutputStream": 0, "FileWriter": 0,
	// Java templates: Velocity's evaluate(context, writer, logTag, template)
	// and FreeMarker's new Template(name, source, cfg). The context or model
	// holds data; only the template source is parsed.
	"Velocity.evaluate": 3, "velocity_engine.evaluate": 3, "freemarker.template.Template": 1,
	// Swift: createFile(atPath:contents:) -- the data written is not the path.
	"createFile.atPath": 0,
	// .NET: the address, not the content or the file name after it.
	"GetStringAsync": 0, "GetStreamAsync": 0, "GetByteArrayAsync": 0, "GetFromJsonAsync": 0,
	"PostAsync": 0, "PostAsJsonAsync": 0, "PutAsJsonAsync": 0, "PatchAsJsonAsync": 0,
	"httpClient.PutAsync": 0, "httpClient.PatchAsync": 0, "httpClient.DeleteAsync": 0, "_httpClient.PutAsync": 0, "_httpClient.PatchAsync": 0, "_httpClient.DeleteAsync": 0,
	"client.PutAsync": 0, "client.PatchAsync": 0, "client.DeleteAsync": 0, "_client.PutAsync": 0, "_client.PatchAsync": 0, "_client.DeleteAsync": 0,
	"http.PutAsync": 0, "http.PatchAsync": 0, "http.DeleteAsync": 0, "_http.PutAsync": 0, "_http.PatchAsync": 0, "_http.DeleteAsync": 0,
	"DownloadData": 0, "DownloadFile": 0, "DownloadStringTaskAsync": 0, "DownloadDataTaskAsync": 0, "DownloadFileTaskAsync": 0,
	"WebRequest.CreateHttp": 0, "HttpRequestMessage": 1,
	// Entity Framework Core: the text, not the values it binds.
	"ExecuteSqlRaw": 0, "ExecuteSqlRawAsync": 0, "FromSqlRaw": 0, "SqlQueryRaw": 0,
	// And Dapper.
	"DbConnection.Query": 0, "CommandDefinition": 0,
	// Not a bare `open`: Python's takes the path first, Perl's third.
	// URLs.
	// Python
	"requests.get": 0, "requests.post": 0, "requests.put": 0, "requests.patch": 0,
	"requests.delete": 0, "requests.head": 0, "requests.options": 0,
	"requests.request": 1, "urllib.request.urlopen": 0, "urlopen": 0,
	"httpx.get": 0, "httpx.post": 0, "httpx.put": 0, "httpx.delete": 0, "httpx.request": 1,
	"httpx.patch": 0, "httpx.head": 0, "aiohttp.ClientSession.get": 0,
	// JavaScript
	"needle.get": 0, "needle.post": 0, "needle.put": 0, "needle.patch": 0, "needle.delete": 0, "needle.head": 0,
	"fetch": 0, "axios.get": 0, "axios.post": 0, "axios.put": 0, "axios.patch": 0, "axios.delete": 0, "axios.head": 0,
	"http.get": 0, "https.get": 0,
	// Go
	"http.Get": 0, "http.Post": 0, "http.PostForm": 0, "http.Head": 0, "http.NewRequest": 1,
	// C# / Ruby
	"HttpClient.GetAsync": 0, "GetAsync": 0, "WebClient.DownloadString": 0, "DownloadString": 0,
	"HTTParty.get": 0, "Faraday.get": 0, "URI.open": 0,
}

// sinkValueKeyword is the name by which a sink's value slot may be passed
// instead of by position: Python's HTTP clients all accept `url=`.
// Python's HTTP clients all accept `url=`; axios's config object carries the
// URL as its `url` property, against an optional `baseURL`.
var sinkValueKeyword = map[string][]string{
	"requests.get": {"url"}, "requests.post": {"url"}, "requests.put": {"url"}, "requests.patch": {"url"},
	"requests.delete": {"url"}, "requests.head": {"url"}, "requests.options": {"url"}, "requests.request": {"url"},
	"httpx.get": {"url"}, "httpx.post": {"url"}, "httpx.put": {"url"}, "httpx.patch": {"url"},
	"httpx.delete": {"url"}, "httpx.head": {"url"}, "httpx.request": {"url"},
	"urllib.request.urlopen": {"url"}, "urlopen": {"url"}, "aiohttp.ClientSession.get": {"url"},
	"axios": {"url", "baseURL"}, "axios.request": {"url", "baseURL"},
	// The text of a query: PEP 249, psycopg, Django, SQLAlchemy.
	"cursor.execute": sqlTextNames, "cursor.executemany": sqlTextNames, "connection.execute": sqlTextNames,
	"db.execute": sqlTextNames, "session.execute": sqlTextNames, "sqlalchemy.text": {"text"},
}

// boundNames are the names under which a driver takes the values that it binds.
var boundNames = wordSet("args params parameters seq_of_params seq_of_parameters values vars vars_list")

var sqlTextNames = []string{"operation", "query", "sql", "statement"}

// besidePath are the named arguments of a call that sends a file which don't choose
// the file: the name offered for the download, its type and how it is shown, in Flask's
// send_file. An argument not listed here still counts.
var rubyOption = regexp.MustCompile(`^\s*(\w+):\s`)

var besidePath = map[string]map[string]bool{
	"send_file": {
		"download_name": true, "attachment_filename": true, "mimetype": true, "as_attachment": true,
		"filename": true, "type": true, "disposition": true, // Rails
	},
}

// onlyBesidePath reports a variable that the call reads in such arguments and
// nowhere else. A variable the call reads in no argument nox could place still counts;
// no such input is known, so no test shows it.
func onlyBesidePath(sink *taint.Sink, info taint.SinkArgInfo, name string) bool {
	beside := besidePath[sink.Call]
	if beside == nil {
		return false
	}
	found := false
	for i, slot := range info.PositionalVars {
		if !slices.Contains(slot, name) {
			continue
		}
		if !optionBesidePath(sink, info, i) {
			return false
		}
		found = true
	}
	for kw, vars := range info.KeywordVars {
		if slices.Contains(vars, name) {
			if !beside[kw] {
				return false
			}
			found = true
		}
	}
	return found
}

// optionBesidePath reports whether the argument in a slot is a Ruby option, which is read
// as positional, that chooses no file: `filename: params[:name]`.
func optionBesidePath(sink *taint.Sink, info taint.SinkArgInfo, slot int) bool {
	if slot < 0 || slot >= len(info.PositionalArgs) {
		return false
	}
	m := rubyOption.FindStringSubmatch(info.PositionalArgs[slot])
	return len(m) > 1 && besidePath[sink.Call][m[1]]
}

// keywordValue reports whether the call passes the sink's value slot by name,
// and the variables in that argument: the caller reports only those, so a
// fixed url= beside a tainted body is no finding. A literal url= has no
// variables and gives (nil, true): nothing in it can carry a request value.
// A value with no variable but a call in it (an inline source) gives
// ok false, leaving the call to its existing treatment.
func keywordValue(sink *taint.Sink, info taint.SinkArgInfo, hasInfo bool) (vars []string, ok bool) {
	names, known := sinkValueKeyword[sink.Call]
	if !known || !hasInfo {
		return nil, false
	}
	for _, kw := range names {
		val, given := info.KeywordArgs[kw]
		if !given {
			continue
		}
		ok = true
		if len(info.KeywordVars[kw]) == 0 && strings.Contains(val, "(") {
			return nil, false
		}
		vars = append(vars, info.KeywordVars[kw]...)
	}
	return vars, ok
}

// handingOnCalls are the calls whose result carries their argument's text on:
// string formatting, joining and trimming, case changes, conversions to a
// string, a builder's append. A value bound through anything else -- a query,
// a serializer, a lookup, split() -- is a different value that may still
// depend on the argument, which the forward pass keeps tainted and a summary
// does not hand to a caller.
var handingOnCalls = map[string]bool{
	// An address made of a text is that text (#1416): new URL(u), url.toURI().
	"URL": true, "URI": true, "Uri": true, "URI.create": true, "HttpUrl.parse": true, "HttpUrl.get": true,
	"toURL": true, "toURI": true, "toUri": true, "toHttpUrl": true,
	"URL.parse": true, "url.parse": true, "urlparse": true, "urlsplit": true,
	"format": true, "Format": true, "sprintf": true, "Sprintf": true, "formatted": true,
	"join": true, "Join": true, "concat": true, "replace": true, "replaceAll": true,
	"strip": true, "lstrip": true, "rstrip": true, "trim": true, "trimStart": true, "trimEnd": true,
	"TrimSpace": true, "lower": true, "upper": true, "toLowerCase": true, "toUpperCase": true,
	"ToLower": true, "ToUpper": true, "toString": true, "ToString": true, "valueOf": true,
	"str": true, "String": true, "append": true, "encode": true, "decode": true,
}

// handsOn reports a statement whose every call hands its argument on (see
// handingOnCalls); a statement with no call does.
func handsOn(calls []string) bool {
	for _, c := range calls {
		name := c
		if i := strings.LastIndexByte(c, '.'); i >= 0 {
			name = c[i+1:]
		}
		if !handingOnCalls[name] && !handingOnCalls[c] {
			return false
		}
	}
	return true
}

// numberMatters reports whether name, a number, can do harm as one: as the port of a
// request, or below zero behind a minus, where SQL starts a comment.
func numberMatters(class taint.VulnClass, info taint.SinkArgInfo, name string) bool {
	switch class {
	case taint.VulnSSRF:
		return info.InHost[name]
	case taint.VulnSQLInjection:
		return info.AfterMinus[name]
	}
	return false
}
