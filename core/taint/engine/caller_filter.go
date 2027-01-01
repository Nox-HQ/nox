package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// THE CALLER CHOOSES THE FILTER (TAINT-016, CWE-639).
//
//	An object the client sends is used as the filter of a database read or
//	bulk write, so the client chooses which fields and values select records.
//
// applyCallerFilters records, beside such a call, a synthetic call whose one
// argument is the part of the filter the client can shape: the filter itself,
// or what a filter literal spreads. What the application sets after that
// keeps the choice with it -- a key naming an owner, a scope spread in, AND --
// and a value under a key the code names is one value, not a filter.
//
// WHAT IT READS: the request's body or query, a member of it, a @Body object,
// and copies and spreads of these, used as `where` or bare in a database read,
// through the functions the engine already follows, and nothing beyond that.

const callerFilterCall = "record_filter.where"

var (
	// filterReads take their filter as `where`, or bare.
	filterReads = setOfNames("findMany", "findFirst", "findFirstOrThrow", "findUnique", "findUniqueOrThrow",
		"findOne", "find", "findAll", "findAndCount", "findAndCountAll", "findBy", "findOneBy", "countBy",
		"findAndCountBy", "count", "updateMany", "deleteMany", "aggregate", "groupBy")
	// bareFilterReads take the filter itself as their first argument.
	bareFilterReads = setOfNames("find", "findBy", "findOneBy", "countBy", "findAndCount", "findAndCountBy")
	// filterPath is a name or a member of one: criteria, req.body.filter.
	filterPath = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*$`)
	// requestObject is the request's body or query, or a member of it.
	requestObject = regexp.MustCompile(`^(?:req|request|ctx\.request)\??\.(?:body|query)(?:\??\.[A-Za-z_$][\w$]*)*$`)
	// ownerKey names whom records belong to.
	ownerKey = regexp.MustCompile(`(?i)(?:owner|user|tenant|org|organi[sz]ation|account|customer|buyer|seller|vendor|company|team|workspace|author|createdby)(?:_?id)?$`)
	// scopeName names a value that restricts what is selected.
	scopeName = regexp.MustCompile(`(?i)scope|where|owner|tenant|access|visib|restrict`)
	// clientRead is a value taken from what the client sent.
	clientRead = regexp.MustCompile(`\b(?:req|request|ctx\.request)\??\.(?:body|query|params)\b`)
)

func setOfNames(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// applyCallerFilters records the synthetic sink on every JavaScript statement
// whose database call takes a filter the client can shape. It returns where the
// file sets an owner, which a call that hands a filter on is asked about too.
func applyCallerFilters(drafts []unitDraft, lang lexctx.Lang, content []byte) ownerSets {
	if lang != lexctx.LangJavaScript {
		return nil
	}
	owned := readOwnerSets(lexctx.MaskNonCode(lang, content))
	for i := range drafts {
		for j := range drafts[i].stmts {
			st := &drafts[i].stmts[j]
			// Every database read of the statement, and every call of a name.
			var parts []string
			read, known := map[string]bool{}, map[string]bool{}
			for _, call := range st.calls {
				info, ok := st.sinkArgs[call]
				if !ok || read[call] {
					continue // the calls of one name are read together
				}
				read[call] = true
				info.each(func(a *sinkArgDraft) {
					workcount.Add(workcount.Rescan, len(a.argsCode))
					for _, p := range filterParts(call, a.argsCode) {
						if !known[p] {
							known[p] = true
							parts = append(parts, p)
						}
					}
				})
			}
			if len(parts) == 0 {
				continue
			}
			parts = slices.DeleteFunc(parts, func(p string) bool {
				return owned.between(p, drafts[i].headerLine, st.line)
			})
			if len(parts) == 0 {
				continue
			}
			expr := parts[0]
			if len(parts) > 1 || !filterPath.MatchString(expr) {
				expr = "{ ..." + strings.Join(parts, ", ...") + " }"
			}
			code := callerFilterCall + "(" + expr + ")"
			made, ok := recognizeStatement(langJavaScript, logicalLine{line: st.line, code: code, raw: code})
			if !ok {
				continue
			}
			st.calls = append(st.calls, callerFilterCall)
			st.sinkArgs[callerFilterCall] = made.sinkArgs[callerFilterCall]
		}
	}
	return owned
}

// filterParts returns what of a database call's filter the client could
// shape: values that are the filter or are spread into it.
func filterParts(call, args string) []string {
	segs := strings.Split(call, ".")
	method := segs[len(segs)-1]
	if !filterReads[method] || segs[0] == "mongo_collection" {
		return nil
	}
	// A read of the data layer, not of an array or the application's service.
	if !writesRecords(call) && !slices.ContainsFunc(segs, func(s string) bool {
		return s == "prisma" || strings.HasPrefix(s, "getRepository")
	}) {
		return nil
	}
	list := splitTopLevelArgs(args)
	if len(list) == 0 {
		return nil
	}
	first := wholeExpr(mergeAsSpread(list[0]))
	for _, entry := range objectEntries(first) {
		if entry == "where" {
			return []string{"where"}
		}
		if value, ok := strings.CutPrefix(entry, "where:"); ok {
			return partsOf(value)
		}
	}
	if bareFilterReads[method] && (filterPath.MatchString(first) || len(spreadParts(first)) > 0) {
		return partsOf(first)
	}
	return nil
}

// partsOf returns the client-shapeable parts of a filter expression.
func partsOf(expr string) []string {
	e := wholeExpr(mergeAsSpread(strings.TrimSpace(expr)))
	if filterPath.MatchString(e) {
		return []string{e}
	}
	var out []string
	entries := objectEntries(e)
	restricted := false // by an entry after the one being read
	for i := len(entries) - 1; i >= 0; i-- {
		part, spread := strings.CutPrefix(entries[i], "...")
		if spread && !restricted {
			if part = wholeExpr(part); filterPath.MatchString(part) {
				out = append(out, part)
			}
		}
		restricted = restricted || restricts(entries[i])
	}
	slices.Reverse(out)
	return out
}

// restricts reports an entry of a filter literal that keeps the choice of
// records with the application, whatever was spread before it.
func restricts(entry string) bool {
	workcount.Add(workcount.Rescan, len(entry))
	if spread, ok := strings.CutPrefix(entry, "..."); ok {
		return scopeName.MatchString(spread) && !clientRead.MatchString(spread)
	}
	key, value, ok := strings.Cut(entry, ":")
	if !ok {
		value = key // shorthand
	}
	key = strings.Trim(strings.TrimSpace(key), `'"`)
	if key == "AND" {
		return true
	}
	return ownerKey.MatchString(key) && !clientRead.MatchString(value)
}

// ownerSets are the lines on which the code sets an owner on a name:
// filter.tenantId = user.tenantId. Lines are in file order.
type ownerSets map[string][]int

// memberSet is an assignment to a member of a name or of a member, and its
// value.
var memberSet = regexp.MustCompile(`(?:^|[^\w$.?])([A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*?)\??\.([A-Za-z_$][\w$]*)\s*=([^=;][^;]*)`)

// readOwnerSets reads the file once.
func readOwnerSets(code []byte) ownerSets {
	workcount.Add(workcount.Rescan, len(code))
	sets := ownerSets{}
	for n, line := range strings.Split(string(code), "\n") {
		if !strings.Contains(line, "=") || !strings.Contains(line, ".") {
			continue // no member is set here
		}
		for _, m := range memberSet.FindAllStringSubmatch(line, -1) {
			if m[2] == "AND" || ownerKey.MatchString(m[2]) && !clientRead.MatchString(m[3]) {
				name := plainPath(m[1])
				sets[name] = append(sets[name], n+1)
			}
		}
	}
	return sets
}

// plainPath writes req?.body as req.body.
func plainPath(path string) string { return strings.ReplaceAll(path, "?.", ".") }

// between reports that an owner is set on the name from the line from and
// before the line to.
func (o ownerSets) between(name string, from, to int) bool {
	lines := o[plainPath(name)]
	i, _ := slices.BinarySearch(lines, from)
	return i < len(lines) && lines[i] < to
}

// ownedArgument reports that, before a call, the unit sets an owner on what the
// call hands on: the argument itself, or the variable that carries it.
func ownedArgument(unit *taint.Unit, arg, v string, line int) bool {
	if len(arg) > maxReadExpr { // read once for each tainted value
		return false
	}
	workcount.Add(workcount.Rescan, len(arg))
	owned := ownerSets(unit.OwnersSet)
	if path := wholeExpr(arg); filterPath.MatchString(path) && owned.between(path, unit.Line, line) {
		return true
	}
	return v != "" && owned.between(v, unit.Line, line)
}

// opensAsFilter is the one answer to whether an expression is an object whose
// keys the client chooses. root reports a name or member that is such an
// object; whole that the expression as a whole is what the client sent. A
// literal is one only through what it spreads with nothing after it that keeps
// the choice with the application, and the result of a call is never one,
// unless the call reads the request itself (await request.json()).
func opensAsFilter(expr string, whole bool, root func(string) bool) bool {
	if len(expr) > maxReadExpr { // read once for each tainted value
		return whole
	}
	workcount.Add(workcount.Rescan, len(expr))
	e := wholeExpr(mergeAsSpread(expr))
	if strings.HasPrefix(e, "{") {
		return slices.ContainsFunc(partsOf(e), root)
	}
	if strings.HasSuffix(e, ")") && !isWholeExpr("javascript", e) {
		return false
	}
	return whole || filterPath.MatchString(e) && root(e)
}

// isOrUnder reports the name v itself or a member of it.
func isOrUnder(v string) func(string) bool {
	return func(p string) bool {
		return v != "" && (p == v || strings.HasPrefix(p, v+".") || strings.HasPrefix(p, v+"?."))
	}
}

// callerFilterReaches reports whether the tainted value v is an object the
// client shapes and is, or is spread into, the filter.
func callerFilterReaches(unit *taint.Unit, info taint.SinkArgInfo, v string, ti taintInfo) bool {
	if len(info.PositionalArgs) == 0 || len(info.PositionalArgs[0]) > maxReadExpr {
		return false
	}
	expr := info.PositionalArgs[0]
	workcount.Add(workcount.Rescan, len(expr))
	parts := spreadParts(wholeExpr(expr))
	if len(parts) == 0 {
		parts = []string{wholeExpr(expr)}
	}
	if inlineOperandName(0) == v {
		// Read off the request in the filter itself.
		return slices.ContainsFunc(parts, requestObject.MatchString) && nosqlValue("javascript", unit, ti)
	}
	if !ti.open || !slices.ContainsFunc(parts, isOrUnder(v)) {
		return false
	}
	// A helper's own parameter: what it holds is decided where it is called.
	return ti.src.Kind == SourceParameter || nosqlValue("javascript", unit, ti)
}

// objectParam is a parameter declared as an object of any keys.
var objectParam = regexp.MustCompile(`([A-Za-z_$][\w$]*)\??\s*:\s*(?:Record\s*<|any\b|object\b|\{)`)

// jsObjectParams returns the parameters a function header declares as objects.
func jsObjectParams(header string) map[string]bool {
	var out map[string]bool
	for _, m := range objectParam.FindAllStringSubmatch(header, -1) {
		if out == nil {
			out = map[string]bool{}
		}
		out[m[1]] = true
	}
	return out
}
