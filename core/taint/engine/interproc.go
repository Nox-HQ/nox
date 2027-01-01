package engine

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/taint"
)

// This file adds SAME-FILE interprocedural taint analysis on top of the
// intraprocedural StructuralEngine, via FUNCTION SUMMARIES. It is the multiplier
// that catches injection bugs split across helper functions defined in the same
// file — the common "thin handler delegates to a helper that does the dangerous
// thing" shape.
//
// HOW IT WORKS
//
//  1. Summarize each locally-defined function (funcSummary) by asking, for every
//     parameter i: does parameter i reach a catalog SINK unsanitized inside the
//     body (sinksArg), does it flow UNSANITIZED to the function's return
//     (returnsTaintedIf), and for which classes is it SANITIZED before either
//     (sanitizesClass). Summaries are computed by seeding each parameter as a
//     synthetic source and running the same forward propagation the
//     intraprocedural engine uses — so summary semantics never diverge from
//     intraprocedural semantics.
//
//  2. Iterate summaries to a FIXPOINT over the file's call graph (bounded): a
//     helper that returns its argument tainted lets a summary of a caller that
//     wraps then sinks compose across two hops. Iteration is bounded by the
//     function count (a monotone lattice: taint only ever spreads), so it always
//     terminates — recursion and mutual recursion included.
//
//  3. Re-run propagation over each unit, this time RESOLVING calls to local
//     functions against their summaries: a call helper(taintedVar) whose summary
//     says sinksArg(0, cmdi) emits a cross-function Flow (naming helper in Via);
//     x = wrap(taintedVar) whose summary says returnsTaintedIf(0) marks x
//     tainted and analysis continues.
//
// HONEST LIMITS (documented, and exactly where the cross-file taint-analysis
// plugin takes over):
//   - SAME-FILE ONLY. A callee defined in another file is an unknown callee: we
//     never invent a sink or propagate taint through it (fail safe — no false
//     positive). Cross-FILE flow remains the taint-analysis plugin's job.
//   - No alias or field/element sensitivity, no control-flow-graph/branch
//     merging (inherited from the intraprocedural engine).
//   - BEST-EFFORT callee resolution: a helper called by its bare local name is
//     resolved; a helper reached through an attribute, a variable holding a
//     function, or a decorator-rewrapped name is treated as unknown.
//   - BOUNDED FIXPOINT: iteration is capped at the function count; a pathological
//     graph simply stops early with the summaries computed so far (fail safe).
//   - Argument→parameter binding is POSITIONAL only (keyword and *args calls do
//     not bind a specific parameter and are conservatively ignored for
//     summary application, never fabricated).

// argSink records that a parameter reaches a specific catalog sink unsanitized.
// It carries the full Sink so the emitted cross-function Flow keeps the sink's
// RuleID/CWE/VulnClass, and the intermediate function chain that leads to it.
type argSink struct {
	sink taint.Sink
	// chain is the local functions and the calls between the summarized function
	// and the sink (ADR 0007: reported at the sink), nil when it is in the body.
	chain *sinkWay
	// file, line and fn locate the sink statement itself, which may be in a
	// helper several calls down or another file.
	file string
	line int
	fn   string
	// parsed: the sink is reached by an object the function parsed from
	// the parameter's text (taint.Flow.WholeParsed).
	parsed bool
	// environment: see taint.Flow.EnvironmentOnly.
	environment   bool
	nonArgvSource taint.SourceKind
}

// funcSummary is the interprocedural summary of one locally-defined function.
// All maps are keyed by positional parameter index. Absence means "no observed
// effect for that parameter" (fail safe: we never assume an effect we did not
// derive).
type funcSummary struct {
	name   string
	params []string
	// sinksArg[i] lists the sinks parameter i reaches unsanitized.
	sinksArg map[int][]argSink
	// returnsTaintedIf[i] is true when parameter i flows unsanitized to a return.
	returnsTaintedIf map[int]bool
	// sanitizesClass[i] is the set of vuln classes parameter i is sanitized for
	// before reaching any sink or return. Used to suppress a caller flow whose
	// sink class the helper already neutralized.
	sanitizesClass map[int]map[taint.VulnClass]bool
	// checksClass is the same, whatever else the function returns: one that returns the
	// content of the file has checked its path all the same.
	checksClass map[int]map[taint.VulnClass]bool
	// returnVia[i] is the local-function chain a tainted return value of
	// parameter i passed through (for Via provenance when the return is later
	// sunk). Nearest-caller first.
	returnVia map[int][]string
	// returnsParsed[i]: the value returned for parameter i is an object
	// parsed from its text -- whole, whatever the caller passed.
	returnsParsed map[int]bool
	// returnsNonArgv is a source other than argv in anything the function returns.
	returnsNonArgv taint.SourceKind
	// textReturn names the value a helper returns directly in its only statement.
	textReturn string
	// returnsSource is set when the function returns a value tainted by a real
	// source it reads itself -- a getter such as `function input() { return
	// $_GET['q']; }` -- whatever its arguments. Nil when it does not.
	returnsSource *taintInfo
	// returnsRaw are the classes for which the function may return a source of its own
	// that nothing has cleaned, on one way or beside its arguments. Whatever it does to
	// an argument, the result is not clean of them.
	returnsRaw map[taint.VulnClass]bool
	// returnsArgv says that every return is a list which starts a fixed program.
	returnsArgv bool
}

// sinkWay is the way from a function to a sink through the calls between: a list in
// which each caller adds one entry in front and shares the rest. Summaries are computed
// again in every round, and a copy of the whole way for each sink in each of them made a
// long chain of calls take minutes.
type sinkWay struct {
	via  []string        // the functions, nearest caller first
	step *taint.CallStep // the call; nil in the function the sink is in
	next *sinkWay
	// calls is how many calls the way has.
	calls int
}

// maxWay is the most calls on the way to a sink that a summary holds. Without a bound,
// each function of a chain would hold the sinks of all below it.
const maxWay = 64

// written returns the chain as a flow carries it.
func (c *sinkWay) written() (via []string, path []taint.CallStep) {
	for ; c != nil; c = c.next {
		via = append(via, c.via...)
		if c.step != nil {
			path = append(path, *c.step)
		}
	}
	return via, path
}

// chain is how the flow at i gets to its sink, nil when that is in the function itself.
func (r *passResult) chain(i int) *sinkWay {
	if i < len(r.chains) && r.chains[i] != nil {
		return r.chains[i]
	}
	if via := r.flows[i].Via; len(via) > 0 {
		return &sinkWay{via: via}
	}
	return nil
}

// newFuncSummary returns an empty summary for name.
func newFuncSummary(name string) *funcSummary {
	return &funcSummary{
		name:             name,
		sinksArg:         map[int][]argSink{},
		returnsTaintedIf: map[int]bool{},
		sanitizesClass:   map[int]map[taint.VulnClass]bool{},
		checksClass:      map[int]map[taint.VulnClass]bool{},
		returnVia:        map[int][]string{},
		returnsParsed:    map[int]bool{},
		returnsRaw:       map[taint.VulnClass]bool{},
	}
}

// maxFixpointIterations bounds summary refinement, which passes a function's
// answer on by at least one call a round. Taint only spreads, so for that a
// chain cut off at the bound is incomplete, not wrong. What a function clears
// shrinks as taint spreads, and there the last answer may be too good: see
// computeSummariesWith.
const maxFixpointIterations = 64

// AnalyzeFile runs SAME-FILE interprocedural taint analysis over all units of a
// single file (as produced by ExtractUnits). It returns every un-sanitized
// source→sink flow, whether intraprocedural (source and sink in one function) or
// interprocedural (source in a caller, sink reached through a locally-defined
// helper). Flows are deterministic and de-duplicated.
//
// Determinism: units are processed in their extraction order (source order),
// summaries converge to a fixpoint independent of iteration count, and flows are
// sorted by the shared sortFlows ordering before return.
func (e *StructuralEngine) AnalyzeFile(units []taint.Unit) []taint.Flow {
	flows, _ := e.AnalyzeFileWithSuppressions(units)
	return flows
}

// AnalyzeFileWithSuppressions is AnalyzeFile plus the flows it refused to
// report. See taint.Suppression.
func (e *StructuralEngine) AnalyzeFileWithSuppressions(units []taint.Unit) ([]taint.Flow, []taint.Suppression) {
	if len(units) == 0 {
		return nil, nil
	}
	lang := units[0].Language
	units = e.withPropertySanitizers(units)

	summaries := e.computeSummaries(lang, units)

	var flows []taint.Flow
	var suppressed []taint.Suppression
	seen := map[flowKey]int{}
	type site struct {
		file, rule string
		line       int
	}
	type refusal struct {
		file, rule, call string
		line             int
	}
	var sites map[site]bool
	var refused map[refusal]bool
	if units[len(units)-1].IterationScopes != nil {
		sites, refused = map[site]bool{}, map[refusal]bool{}
	}
	for i := range units {
		res := e.forwardPass(lang, &units[i], nil, summaries)
		for j := range res.suppressed {
			sup := &res.suppressed[j]
			at := refusal{sup.FilePath, sup.RuleID, sup.SinkCall, sup.SinkLine}
			if units[i].IterationScopes == nil || !refused[at] {
				suppressed = append(suppressed, *sup)
			}
			if refused != nil {
				refused[at] = true
			}
		}
		for j := range res.flows {
			f := &res.flows[j]
			at := site{f.FilePath, f.Sink.RuleID, f.SinkLine}
			if units[i].IterationScopes != nil && sites[at] {
				// The iteration unit supplements the ordinary units, also with what
				// else goes into a path beside argv.
				if other := (taintInfo{src: f.Source, nonArgvSource: f.NonArgvSource}).nonArgv(); e.TrackCommandLinePaths && other != "" {
					for k := range flows {
						if o := &flows[k]; at == (site{o.FilePath, o.Sink.RuleID, o.SinkLine}) {
							o.NonArgvSource = cmp.Or(o.NonArgvSource, other)
						}
					}
				}
				continue
			}
			k := flowKey{f.SinkLine, f.SinkCall, f.SourceLine, f.SourceVar, f.Sink.RuleID, 0}
			if len(f.Path) > 0 {
				k.callLine = f.Path[0].Line
			}
			if at, dup := seen[k]; dup {
				if e.TrackCommandLinePaths {
					flows[at].NonArgvSource = cmp.Or(flows[at].NonArgvSource, taintInfo{src: f.Source, nonArgvSource: f.NonArgvSource}.nonArgv())
				}
				continue
			}
			seen[k] = len(flows)
			if sites != nil {
				sites[at] = true
			}
			flows = append(flows, *f)
		}
	}
	flows = append(flows, e.paramSQLFlows(lang, units, summaries, flows)...)
	sortFlows(flows)
	flows = onePerSink(flows)
	sortSuppressions(suppressed)
	return flows, suppressed
}

// onePerSink keeps, at each sink (file, line, rule), the interprocedural
// flows only where nothing else is reported, and then only the first.
//
// An interprocedural flow is reported at its sink inside the helper (ADR
// 0007), so every caller that hands a source to the same helper lands on the
// same line. They are one defect -- the fix goes in the helper -- and the
// call path of the first, in the flow order, is the evidence shown. A flow
// whose source is in the helper itself already names that sink, and a
// caller's path adds nothing a reader acts on. Intraprocedural flows are left
// as they were.
func onePerSink(flows []taint.Flow) []taint.Flow {
	type at struct {
		file, rule string
		line       int
	}
	direct := map[at]bool{}
	nonArgv := map[at]taint.SourceKind{} // of every flow, kept or not
	for i := range flows {
		f := &flows[i]
		k := at{f.FilePath, f.Sink.RuleID, f.SinkLine}
		if len(f.Path) == 0 {
			direct[k] = true
		}
		nonArgv[k] = cmp.Or(nonArgv[k], taintInfo{src: f.Source, nonArgvSource: f.NonArgvSource}.nonArgv())
	}
	taken := map[at]int{}
	out := flows[:0:0]
	for i := range flows {
		f := &flows[i]
		if len(f.Path) == 0 {
			out = append(out, *f)
			continue
		}
		k := at{f.FilePath, f.Sink.RuleID, f.SinkLine}
		if direct[k] {
			continue
		}
		if j, ok := taken[k]; ok {
			// Another caller reaching the same sink: one finding, every path.
			if !hasPath(out[j], f.Path) {
				out[j].OtherPaths = append(out[j].OtherPaths, f.Path)
			}
			out[j].OtherPaths = append(out[j].OtherPaths, f.OtherPaths...)
			continue
		}
		taken[k] = len(out)
		out = append(out, *f)
	}
	for i := range out {
		f := &out[i]
		f.NonArgvSource = nonArgv[at{f.FilePath, f.Sink.RuleID, f.SinkLine}]
	}
	return out
}

// hasPath reports whether f already carries path, as its own or another's.
func hasPath(f taint.Flow, path []taint.CallStep) bool {
	if slices.Equal(f.Path, path) {
		return true
	}
	for _, p := range f.OtherPaths {
		if slices.Equal(p, path) {
			return true
		}
	}
	return false
}

// SourceParameter is the source kind of a flow from a function's own
// parameter, which no source in the file establishes as untrusted.
const SourceParameter = taint.SourceKind("parameter")

// paramSQLFlows reports a SQL query built from a function's parameter by string
// formatting, inside the function, when the file shows no source for it.
//
// Taint needs a source, and in the commonest SQL injection shape the source is
// not in the file: a handler parses the request and calls a DAO method in
// another file, and the DAO concatenates its argument into the query. The
// summaries already compute, for every function, which parameters reach which
// sinks -- and that was used only when a caller in the same file passed a
// source in. This reports the SQL injection class of it, at the sink, held to
// the premise in sqltext.go: the parameter must have been combined with
// literal SQL text (Flow.SQLBuilt). A parameter passed through whole
// (`run(sql)` calling `cursor.execute(sql)`) is a wrapper's contract, not a
// query built from data, and is not reported.
//
// Not reported either: a sink a reported flow already names at the same line
// (a source in the same function), and a function a reported cross-function
// flow already goes through for the same rule (a source in a caller in this
// file), so one query is one finding.
func (e *StructuralEngine) paramSQLFlows(lang string, units []taint.Unit, summaries map[string]*funcSummary, reported []taint.Flow) []taint.Flow {
	type sinkAt struct {
		line int
		rule string
	}
	atSink := map[sinkAt]bool{}
	throughFn := map[string]bool{}
	for i := range reported {
		f := &reported[i]
		atSink[sinkAt{f.SinkLine, f.Sink.RuleID}] = true
		for _, fn := range f.Via {
			throughFn[fn+"\x00"+f.Sink.RuleID] = true
		}
	}
	var out []taint.Flow
	for i := range units {
		u := &units[i]
		if u.FuncName == "" || len(u.Params) == 0 {
			continue
		}
		for _, param := range u.Params {
			if u.Connections[param] {
				continue // no text
			}
			seed := map[string]taintInfo{param: {
				src:     taint.Source{Call: u.FuncName + ":" + param, Kind: SourceParameter},
				cleared: map[taint.VulnClass]bool{},
			}}
			res := e.forwardPass(lang, u, seed, summaries)
			for j := range res.flows {
				f := res.flows[j]
				k := sinkAt{f.SinkLine, f.Sink.RuleID}
				if f.Sink.VulnClass != taint.VulnSQLInjection || f.Source.Kind != SourceParameter ||
					f.Source.Call != u.FuncName+":"+param || res.chain(j) != nil || !f.SQLBuilt ||
					atSink[k] || throughFn[u.FuncName+"\x00"+f.Sink.RuleID] {
					continue
				}
				atSink[k] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// flowKey de-duplicates flows that the intraprocedural and interprocedural
// passes could both surface (a source→sink pair reachable two ways is one bug).
type flowKey struct {
	sinkLine   int
	sinkCall   string
	sourceLine int
	sourceVar  string
	ruleID     string
	// callLine is an interprocedural flow's first call (Path[0]): reported
	// at the helper's sink (ADR 0007), two calls passing the same variable
	// share every other field, and each is a path the finding must keep.
	callLine int
}

// computeSummaries derives a funcSummary for each named function, iterating to a
// bounded fixpoint so summaries that depend on other summaries (a helper that
// returns tainted, then whose result is sunk) converge.
func (e *StructuralEngine) computeSummaries(lang string, units []taint.Unit) map[string]*funcSummary {
	return e.computeSummariesWith(lang, units, nil)
}

// computeSummariesWith is computeSummaries with the summaries of calls bound
// to other files' functions supplied as fixed inputs (crossfile.go).
func (e *StructuralEngine) computeSummariesWith(lang string, units []taint.Unit, external map[string]*funcSummary) map[string]*funcSummary {
	summaries := make(map[string]*funcSummary, len(units)+len(external))
	for k, v := range external {
		summaries[k] = v
	}
	for i := range units {
		if units[i].FuncName != "" {
			summaries[units[i].FuncName] = newFuncSummary(units[i].FuncName)
		}
	}

	if changing := e.refine(lang, units, summaries, nil); len(changing) > 0 {
		// Cut off while still changing: these functions, and all that call them,
		// may yet turn out to return a raw value, so they clear nothing (#1408).
		e.refine(lang, units, summaries, withCallers(units, summaries, changing))
	}
	return summaries
}

// refine recomputes the summaries until none changes, or up to the bound, and
// returns the functions that changed in its last round. Those in unsure clear nothing.
func (e *StructuralEngine) refine(lang string, units []taint.Unit, summaries map[string]*funcSummary, unsure map[string]bool) map[string]bool {
	// Two functions may share a name (overloads, methods of two classes), and the
	// last one's summary is kept. Each is compared with its own answer of the round
	// before: compared with its namesake's, the two would never settle.
	last := make([]*funcSummary, len(units))
	named := make(map[string]int, len(units))
	for i := range units {
		last[i] = summaries[units[i].FuncName]
		named[units[i].FuncName]++
	}
	order := calleesFirst(units, summaries)
	var changing map[string]bool
	for iter := 0; iter < maxFixpointIterations; iter++ {
		changing = map[string]bool{}
		for _, i := range order {
			u := &units[i]
			next := e.summarize(lang, u, summaries)
			if unsure[u.FuncName] {
				next.sanitizesClass = map[int]map[taint.VulnClass]bool{}
				next.checksClass = map[int]map[taint.VulnClass]bool{}
			}
			if named[u.FuncName] > 1 {
				next.returnsArgv = false // the call can mean the other one
			}
			if !summaryEqual(last[i], next) {
				changing[u.FuncName] = true
			}
			last[i] = next
			if !summaryEqual(summaries[u.FuncName], next) {
				summaries[u.FuncName] = next
			}
		}
		if len(changing) == 0 {
			break
		}
	}
	return changing
}

// calleesFirst is the order in which one round settles most summaries: a function after
// those it calls. Functions of one name stay together, in the order of the file. In file
// order a chain of calls, written from the top down, needed a round for each call in it.
func calleesFirst(units []taint.Unit, summaries map[string]*funcSummary) []int {
	named := map[string][]int{}
	for i := range units {
		if name := units[i].FuncName; name != "" {
			named[name] = append(named[name], i)
		}
	}
	order := make([]int, 0, len(units))
	seen := make(map[string]bool, len(named))
	var visit func(name string)
	visit = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		for _, i := range named[name] {
			for j := range units[i].Stmts {
				for _, call := range units[i].Stmts[j].Calls {
					if sum := resolveLocalCallee(call, summaries); sum != nil {
						visit(sum.name)
					}
				}
			}
		}
		order = append(order, named[name]...)
	}
	for i := range units {
		visit(units[i].FuncName)
	}
	return order
}

// withCallers returns the named functions and every function of units that
// reaches one of them through calls.
func withCallers(units []taint.Unit, summaries map[string]*funcSummary, named map[string]bool) map[string]bool {
	callers := map[string][]string{}
	for i := range units {
		if units[i].FuncName == "" {
			continue
		}
		for j := range units[i].Stmts {
			for _, call := range units[i].Stmts[j].Calls {
				if sum := resolveLocalCallee(call, summaries); sum != nil {
					callers[sum.name] = append(callers[sum.name], units[i].FuncName)
				}
			}
		}
	}
	out := maps.Clone(named)
	queue := slices.Collect(maps.Keys(named))
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for _, c := range callers[name] {
			if !out[c] {
				out[c] = true
				queue = append(queue, c)
			}
		}
	}
	return out
}

// summarize computes the summary of one function by seeding each parameter as a
// distinct synthetic source and running the interprocedural-aware forward pass
// (so a parameter that flows through ANOTHER local helper's summary is tracked).
// It observes, per parameter, whether the tainted value reaches a sink, reaches a
// return, and which classes it was sanitized for.
func (e *StructuralEngine) summarize(lang string, u *taint.Unit, summaries map[string]*funcSummary) *funcSummary {
	sum := newFuncSummary(u.FuncName)
	sum.params = u.Params
	if len(u.Stmts) == 1 {
		st := &u.Stmts[0]
		if len(st.Returns) == 1 && wholeExpr(st.Returned) == st.Returns[0] {
			sum.textReturn = st.Returns[0]
		}
	}
	// Unseeded: is the function a GETTER of a source -- does every return in
	// it return a value a source it reads itself taints? One return of
	// request data among others returning constants or computed values
	// (`parse_variable($type, $name)` returning $_SERVER[$name] for one type
	// and literals otherwise) is not a getter, and summarizing it as one
	// tainted every call. The first source in line order names the summary.
	sum.returnsSource = e.getterSource(lang, u, summaries)
	for i := range u.Stmts {
		if st := &u.Stmts[i]; st.IsReturn {
			if sum.returnsArgv = st.ReturnsArgv; !sum.returnsArgv {
				break
			}
		}
	}
	var pass *passResult // any of them shows the function's own sources
	for idx, param := range u.Params {
		// Seed: parameter `param` is tainted by a synthetic "parameter" source.
		seed := map[string]taintInfo{
			param: {
				src:     taint.Source{Call: u.FuncName + ":" + param, Kind: SourceParameter},
				srcLine: 0,
				cleared: map[taint.VulnClass]bool{},
				via:     nil,
				// The parameter is whatever the caller passes; whether that is
				// the whole request object is decided at the call
				// (interprocSinkFlows), so the summary keeps the sink.
				whole: true,
				open:  true,
			},
		}
		res := e.forwardPass(lang, u, seed, summaries)
		pass = &res
		if e.TrackCommandLinePaths {
			sum.returnsNonArgv = cmp.Or(sum.returnsNonArgv, e.returnedNonArgv(lang, u, &res, summaries))
		}

		held := map[sinkSeen]bool{}
		for fi := range res.flows {
			f := &res.flows[fi]
			// The flow is this parameter's when the seed is its source. Its
			// SourceVar is the variable read AT the sink, which is the
			// parameter only when it is passed in unchanged: matching on it
			// left every helper that binds its argument first -- `q = "..." %
			// name; c.execute(q)`, `full = "ls " + cmd; os.system(full)` --
			// without a summary, and the caller's source reached nothing.
			//
			// A binding through a call that does not hand its argument on
			// (`rows = repo.list(filter)`, `parts = cmd.split()`) is not
			// summarized: the forward pass keeps such a value tainted, which
			// is conservative inside one function, and handing that to every
			// caller reported a database row written as JSON as the request
			// text it was filtered by (chronos), and an argv list as a shell
			// string (certbot). Only the parameter itself, or a value built
			// from it by copying and string operations, is the parameter.
			if f.Source.Kind != SourceParameter || f.Source.Call != u.FuncName+":"+param {
				continue
			}
			if f.SourceVar != param && f.ThroughCall && !f.WholeParsed {
				continue
			}
			// A caller takes the first way to a sink; another adds nothing.
			same := sinkSeen{argSinkAt{file: f.FilePath, rule: f.Sink.RuleID, line: f.SinkLine}, f.Sink.Call, f.Sink.VulnClass, f.WholeParsed}
			if held[same] {
				for i := range sum.sinksArg[idx] {
					if as := &sum.sinksArg[idx][i]; as.file == f.FilePath && as.line == f.SinkLine && as.sink.RuleID == f.Sink.RuleID {
						as.environment = as.environment && f.EnvironmentOnly
						as.nonArgvSource = cmp.Or(as.nonArgvSource, f.NonArgvSource)
					}
				}
				continue
			}
			held[same] = true
			sum.sinksArg[idx] = append(sum.sinksArg[idx], argSink{sink: f.Sink, chain: res.chain(fi), file: f.FilePath, line: f.SinkLine, fn: f.FuncName, parsed: f.WholeParsed, environment: f.EnvironmentOnly, nonArgvSource: f.NonArgvSource})
		}
		// Did the parameter's taint reach a return unsanitized? A value is judged as
		// it was at its return and as it was at the end: in a loop, what is set
		// below a return is what the next round returns.
		var cleared map[taint.VulnClass]bool
		own := func(ti taintInfo) bool { return ti.src.Call == u.FuncName+":"+param }
		for i, rv := range res.returned {
			ti, last := res.returnedAs[i], res.state[rv]
			if !own(ti) {
				ti = last
			}
			if !own(ti) {
				continue
			}
			sum.returnsTaintedIf[idx] = true
			sum.returnsParsed[idx] = sum.returnsParsed[idx] || ti.parsed || res.returnedParsed[rv]
			sum.returnVia[idx] = append([]string(nil), ti.via...)
			// Classes the value was sanitized for on the way to every return: one
			// path that returns it raw leaves the caller with a raw value (#1408).
			cls := map[taint.VulnClass]bool{}
			for _, c := range allVulnClasses {
				if (cleared == nil || cleared[c]) && (res.returnedClean[i][c] || ti.cleared[c] && (!own(last) || last.cleared[c])) {
					cls[c] = true
				}
			}
			cleared = cls
		}
		if len(cleared) > 0 {
			sum.sanitizesClass[idx] = cleared
			sum.checksClass[idx] = maps.Clone(cleared)
		}
	}
	if e.TrackCommandLinePaths && pass == nil { // a function without parameters
		res := e.forwardPass(lang, u, nil, summaries)
		sum.returnsNonArgv = e.returnedNonArgv(lang, u, &res, summaries)
	}
	sum.returnsRaw = e.rawReturns(lang, u, pass, summaries)
	for idx, cleared := range sum.sanitizesClass {
		maps.DeleteFunc(cleared, func(c taint.VulnClass, _ bool) bool { return sum.returnsRaw[c] })
		if len(cleared) == 0 {
			delete(sum.sanitizesClass, idx)
		}
	}
	return sum
}

// returnedNonArgv is a source other than argv in any return of u.
func (e *StructuralEngine) returnedNonArgv(lang string, u *taint.Unit, res *passResult, summaries map[string]*funcSummary) (kind taint.SourceKind) {
	for _, ti := range res.returnedAs {
		kind = cmp.Or(kind, ti.nonArgv()) // as it was at its return
	}
	for i := range u.Stmts {
		if st := &u.Stmts[i]; len(st.Returns) > 0 || st.Returned != "" {
			kind = cmp.Or(kind, nonArgvReads(st.Returns, res.state), e.readNonArgv(lang, st), helpersNonArgv(st, summaries))
		}
	}
	return kind
}

// rawReturns are the classes for which a return of u carries a source that is not one of
// its parameters and that nothing has cleaned. pass is a pass over u, if there was one.
func (e *StructuralEngine) rawReturns(lang string, u *taint.Unit, pass *passResult, summaries map[string]*funcSummary) map[taint.VulnClass]bool {
	raw := map[taint.VulnClass]bool{}
	add := func(clean func(taint.VulnClass) bool) {
		for _, c := range allVulnClasses {
			if !clean(c) {
				raw[c] = true
			}
		}
	}
	reads := false
	for i := range u.Stmts {
		st := &u.Stmts[i]
		_, isSource := e.resolveSource(lang, st)
		reads = reads || isSource
		if !st.IsReturn {
			continue
		}
		if isSource {
			cleared := e.sourcesCleared(lang, st.Returned, quoteArgument{})
			add(func(c taint.VulnClass) bool { return cleared[c] })
		}
		for _, call := range st.Calls {
			if own := resolveLocalCallee(call, summaries); own != nil {
				maps.Copy(raw, own.returnsRaw)
			}
		}
	}
	if pass == nil && reads {
		res := e.forwardPass(lang, u, map[string]taintInfo{}, summaries)
		pass = &res
	}
	if pass == nil {
		return raw
	}
	for i, v := range pass.returned {
		for _, ti := range []taintInfo{pass.returnedAs[i], pass.state[v]} {
			if ti.src.Call != "" && ti.src.Kind != SourceParameter {
				add(func(c taint.VulnClass) bool { return pass.returnedClean[i][c] || ti.cleared[c] })
			}
		}
	}
	return raw
}

// sinkSeen is a sink as a caller of the summary tells it from another.
type sinkSeen struct {
	at     argSinkAt
	call   string
	class  taint.VulnClass
	parsed bool
}

// summaryEqual reports whether two summaries are equivalent, so the fixpoint
// loop can detect convergence. It compares the observable effect sets, not the
// pointer identity.
func summaryEqual(a, b *funcSummary) bool {
	if a == nil || b == nil {
		return a == b
	}
	if (a.returnsNonArgv != "") != (b.returnsNonArgv != "") {
		return false
	}
	if a.returnsArgv != b.returnsArgv {
		return false
	}
	if (a.returnsSource == nil) != (b.returnsSource == nil) {
		return false
	}
	if a.returnsSource != nil {
		if a.returnsSource.src.Call != b.returnsSource.src.Call ||
			(a.returnsSource.nonArgvSource != "") != (b.returnsSource.nonArgvSource != "") {
			return false
		}
		a, b := a.returnsSource.logText, b.returnsSource.logText
		if (a == nil) != (b == nil) || a != nil && (a.src.Call != b.src.Call || a.line != b.line || a.file != b.file) {
			return false
		}
	}
	if len(a.returnsTaintedIf) != len(b.returnsTaintedIf) {
		return false
	}
	for k, v := range a.returnsTaintedIf {
		if b.returnsTaintedIf[k] != v || a.returnsParsed[k] != b.returnsParsed[k] {
			return false
		}
	}
	// What a function clears can shrink from one round to the next: a return is
	// found raw only once the function it goes through is known (#1408).
	if !maps.EqualFunc(a.sanitizesClass, b.sanitizesClass, maps.Equal) || !maps.EqualFunc(a.checksClass, b.checksClass, maps.Equal) {
		return false
	}
	if !maps.Equal(a.returnsRaw, b.returnsRaw) {
		return false
	}
	if len(a.sinksArg) != len(b.sinksArg) {
		return false
	}
	for k, av := range a.sinksArg {
		bv := b.sinksArg[k]
		if len(av) != len(bv) {
			return false
		}
		for i := range av {
			if av[i].sink.RuleID != bv[i].sink.RuleID || av[i].sink.Call != bv[i].sink.Call ||
				av[i].file != bv[i].file || av[i].line != bv[i].line || av[i].parsed != bv[i].parsed ||
				av[i].environment != bv[i].environment || (av[i].nonArgvSource != "") != (bv[i].nonArgvSource != "") {
				return false
			}
		}
	}
	return true
}

// getterSource returns the source a function returns from every one of its
// return statements, or nil when some return carries something else or the
// function has none. A return is source-returning when it names a source
// directly (`return $_GET['q']`) or returns a variable the unseeded pass
// leaves tainted by a real source.
//
// Most functions are answered before that pass, which is the cost here (2.0 s
// of a 58 s crewAI scan profile): one with no return, and one with a return
// that names no source and reads no variable (`return None`, `return 1`), can
// only be nil whatever the pass finds. On crewAI that is 12,184 of 15,618
// functions.
func (e *StructuralEngine) getterSource(lang string, u *taint.Unit, summaries map[string]*funcSummary) *taintInfo {
	if !e.mayReturnASource(lang, u) {
		return nil
	}
	return e.passGetterSource(lang, u, summaries)
}

// passGetterSource is getterSource answered by the unseeded pass alone.
func (e *StructuralEngine) passGetterSource(lang string, u *taint.Unit, summaries map[string]*funcSummary) *taintInfo {
	res := e.forwardPass(lang, u, map[string]taintInfo{}, summaries)
	var first *taintInfo
	returns := 0
	for i := range u.Stmts {
		st := &u.Stmts[i]
		if !st.IsReturn {
			continue
		}
		returns++
		var found *taintInfo
		if src, ok := e.resolveSource(lang, st); ok {
			cleared := map[taint.VulnClass]bool{}
			if e.onlyWrapped(lang, st.Returned, st.Returns) {
				maps.Copy(cleared, e.sourcesCleared(lang, st.Returned, quoteArgument{}))
			}
			found = &taintInfo{src: src, srcLine: st.Line, cleared: cleared}
		} else {
			for _, rv := range sortedReads(st.Returns) {
				if ti, ok := res.state[rv]; ok && ti.src.Kind != SourceParameter {
					c := cloneTaintInfo(ti)
					if c.logText != nil {
						if !newBesideView(lang, &taint.Statement{Expr: st.Returned}).holds(rv) {
							c.logText = nil
						} else if c.logText.file == "" {
							origin := *c.logText
							origin.file = u.FilePath
							c.logText = &origin
						}
					}
					found = &c
					break
				}
			}
		}
		if found == nil {
			return nil
		}
		if e.TrackCommandLinePaths && found.src.Kind == taint.SourceArgv {
			found.nonArgvSource = cmp.Or(found.nonArgvSource, nonArgvReads(st.Returns, res.state), e.readNonArgv(lang, st), helpersNonArgv(st, summaries))
		}
		if first == nil {
			first = found
		} else {
			merged := e.weakMerge(*first, *found) // one return with the raw value is enough
			first = &merged
		}
	}
	if returns == 0 {
		return nil
	}
	if first.srcFile == "" {
		first.srcFile = u.FilePath
	}
	return first
}

// onlyWrapped reports an expression that is one source with nothing but calls of one argument
// around it: str(int(request.args["a"])). Whatever stands beside a source could be raw, so a
// return with more in it counts as raw, and so does x.format(int(request.args["a"])).
func (e *StructuralEngine) onlyWrapped(lang, code string, reads []string) bool {
	for {
		code = strings.TrimSpace(code)
		at := 0
		for at < len(code) && (isIdentPart(code[at]) || code[at] == '.') {
			at++
		}
		switch {
		case at == 0:
			return false
		case at == len(code):
			return true
		case code[at] == '[': // the key is a literal, blanked here
			return strings.TrimSpace(code[at+1:]) == "]"
		case code[at] != '(':
			return false
		}
		args, end := balancedArgs(code, at)
		if end != len(code) {
			return false
		}
		if _, ok := e.sourceForChain(lang, code[:at]); ok {
			return true
		}
		if root, _, ok := strings.Cut(code[:at], "."); ok && slices.Contains(reads, root) {
			return false
		}
		code = ""
		for _, arg := range splitTopLevelArgs(args) {
			if strings.IndexFunc(arg, unicode.IsLetter) < 0 {
				continue // the base of a number
			}
			if code != "" {
				return false
			}
			code = arg
		}
	}
}

// mayReturnASource reports whether u has a return, and every return either
// names a source or reads a variable the pass could have tainted.
func (e *StructuralEngine) mayReturnASource(lang string, u *taint.Unit) bool {
	returns := 0
	for i := range u.Stmts {
		st := &u.Stmts[i]
		if !st.IsReturn {
			continue
		}
		returns++
		if len(st.Returns) == 0 {
			if _, ok := e.resolveSource(lang, st); !ok {
				return false
			}
		}
	}
	return returns > 0
}
