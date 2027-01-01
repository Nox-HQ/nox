package engine

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/taint"
)

// Mass assignment (CWE-915) needs more than taint: the value written must be
// the WHOLE request object, so that every field the client sends lands on the
// record. taintInfo.whole marks such a value. It is set where a variable is
// bound to a whole-object source -- the request body itself, or a handler
// parameter bound to the whole body -- and kept only through copies that keep
// every field (`x = y`, `{ ...y }`, a cast). A field read from it, or anything
// computed from it, is the application choosing what to write.

// requestBoundBodyObject is the sentinel for a handler parameter bound to the
// whole request body (NestJS `@Body() dto`), as opposed to one field of it
// (`@Body('name') name`, RequestBoundBody).
const requestBoundBodyObject = "RequestBoundBodyObject"

// wholeObjectSources are the source expressions that are the whole request
// body, per language.
var wholeObjectSources = map[string]map[string]bool{
	"javascript": {
		"req.body": true, "request.body": true, "ctx.request.body": true,
		"JSON.parse(event.body)": true,
		"req.json()":             true, "request.json()": true,
		"req.formData()": true, "request.formData()": true,
	},
	"python": {
		"request.json": true, "request.get_json()": true, "request.form": true,
		"request.form.to_dict()": true, "request.POST": true, "request.POST.dict()": true,
		"request.POST.copy()": true, "request.data": true, "request.json()": true,
	},
}

// pyWholeJSON is the request body parsed as JSON: json.loads(request.body),
// json.loads(request.body.decode("utf-8") or "{}"), request.get_json(force=True).
var pyWholeJSON = regexp.MustCompile(`^(?:json\.loads\(\s*request\.(?:body|data|get_data\(\))\b|request\.get_json\()`)

// kwargsSplatCall is the synthetic call recorded for a Python call that
// passes **x: the mapping's keys become the callee's keyword arguments, so a
// whole request mapping sets whatever fields the client named.
const kwargsSplatCall = "kwargs_splat"

// isWholeExpr reports whether an expression is the whole request object.
func isWholeExpr(lang, expr string) bool {
	e := wholeExpr(expr)
	if lang == "python" {
		e = strings.TrimSpace(strings.TrimPrefix(e, "**"))
		if pyWholeJSON.MatchString(e) {
			return true
		}
	}
	return wholeObjectSources[lang][e]
}

// itemsOfWhole reports whether a loop binding iterates the keys or items of a
// whole request mapping -- `for k, v in request.json.items()`, `for k in
// data` with data whole -- so its names are the ones the client sent.
func itemsOfWhole(lang, expr string, tainted map[string]taintInfo) bool {
	if lang != "python" {
		return false // a JavaScript destructured name is a field
	}
	e := wholeExpr(expr)
	for _, s := range []string{".items()", ".keys()", ".iteritems()"} {
		e = strings.TrimSuffix(e, s)
	}
	if isWholeExpr(lang, e) {
		return true
	}
	ti, ok := tainted[e]
	return ok && ti.whole
}

// applyKwargsSplats records the splat sink on every Python statement whose
// call passes a **mapping, beside the call itself.
func applyKwargsSplats(drafts []unitDraft) {
	for i := range drafts {
		for j := range drafts[i].stmts {
			st := &drafts[i].stmts[j]
			for _, call := range st.calls {
				info, ok := st.sinkArgs[call]
				if !ok || !splatsMapping(info) {
					continue
				}
				st.calls = append(st.calls, kwargsSplatCall)
				st.sinkArgs[kwargsSplatCall] = info
				break
			}
		}
	}
}

func splatsMapping(info sinkArgDraft) bool {
	for _, a := range info.positionalArgs {
		if strings.HasPrefix(strings.TrimSpace(a), "**") {
			return true
		}
	}
	for k := range info.keywordArgs {
		if strings.HasPrefix(k, "**") {
			return true
		}
	}
	return false
}

var (
	tsCast      = regexp.MustCompile(`\s+as\s+[\w.<>\[\]|, ]+$`)
	tsAngleCast = regexp.MustCompile(`^<[\w.<>\[\]| ]+>\s*`)
	spreadOnly  = regexp.MustCompile(`^\{\s*\.{3}\s*([\w.$]+)\s*,?\s*\}$`)
)

// wholeExpr strips what keeps every field of a value -- await, parentheses,
// TypeScript casts, a lone spread into a fresh object -- and returns the
// expression left.
func wholeExpr(expr string) string {
	e := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(expr), ";"))
	for {
		before := e
		e = strings.TrimSpace(strings.TrimPrefix(e, "await "))
		e = tsCast.ReplaceAllString(e, "")
		e = tsAngleCast.ReplaceAllString(e, "")
		if strings.HasPrefix(e, "(") && matchParen(e, 0) == len(e)-1 {
			e = strings.TrimSpace(e[1 : len(e)-1])
		}
		if m := spreadOnly.FindStringSubmatch(e); m != nil {
			e = m[1]
		}
		if m := emptyFallback.FindStringSubmatch(e); m != nil {
			e = strings.TrimSpace(m[1])
		}
		if e == before {
			return e
		}
	}
}

// emptyFallback is a value defaulted to an empty object -- `req.body || {}`,
// `body ?? {}`, Python `request.json or {}` -- which keeps every field the
// client sent.
var emptyFallback = regexp.MustCompile(`^(.+?)\s*(?:\|\||\?\?|\bor\b)\s*(?:\{\s*\}|dict\(\s*\))$`)

// parsedArg returns the argument of an expression that is one JSON parse and
// nothing else: JSON.parse(x), json.loads(x).
func parsedArg(expr string) (string, bool) {
	e := wholeExpr(expr)
	for _, fn := range []string{"JSON.parse(", "json.loads("} {
		if rest, ok := strings.CutPrefix(e, fn); ok && matchParen(e, len(fn)-1) == len(e)-1 {
			return strings.TrimSpace(rest[:len(rest)-1]), true
		}
	}
	return "", false
}

// requestRead is an expression read straight off the request: req.body.draft,
// request.params.x, ctx.request.body.y, request.POST.get("draft").
var requestRead = regexp.MustCompile(`^(?:req|request|ctx\.request)\.`)

// parsesClientString reports whether a source-bound expression parses a
// string the client sent: JSON.parse(req.body.draft), json.loads(s) with s
// tainted by the request. JSON.parse and json.loads are sources themselves
// (deserialized), so a parse of a constant or a file is bound from a source
// too, and is not this.
func parsesClientString(expr string, tainted map[string]taintInfo) bool {
	arg, ok := parsedArg(expr)
	if !ok {
		return false
	}
	if requestRead.MatchString(arg) {
		return true
	}
	if read := jsReadOfValue.FindStringSubmatch(arg); read != nil {
		arg = read[1]
	}
	ti, ok := tainted[arg]
	return ok && ti.src.Kind != taint.SourceDeserialized
}

// isWholeSource reports whether a source binding is the whole request object.
func isWholeSource(lang string, src taint.Source, expr string) bool {
	if src.Call == requestBoundBodyObject {
		return true
	}
	return writesWholeRequest(lang, expr)
}

// keepsWhole reports whether an assignment's value is the tainted variable v
// with every field kept.
func keepsWhole(expr, v string) bool {
	if v == "" {
		return false
	}
	e := wholeExpr(mergeAsSpread(expr))
	return e == v || slices.Contains(spreadParts(e), v)
}

// javaParse is a Java JSON parse into an object: Jackson's
// mapper.readValue(text, Type.class) and Gson's gson.fromJson(text, Type.class).
var javaParse = regexp.MustCompile(`^[\w.]+\.(?:readValue|fromJson)\(`)

// javaDecode is a decoding step that keeps every byte of its first argument:
// URLDecoder.decode(s, cs), Base64.getUrlDecoder().decode(s), new String(b, cs).
var javaDecode = regexp.MustCompile(`^(?:URLDecoder\.decode|Base64\.get(?:Url|Mime)?Decoder\(\)\.decode|new\s+String)\(`)

// parsesWhole reports whether a JVM statement parses the tainted string v
// into an object: every field the client wrote into that string lands on
// it, so the object is whole however v itself was bound (a cookie, one
// request parameter). Only v itself, or v decoded, is parsed text; a value
// computed from v is the application choosing what to parse.
func parsesWhole(expr, v string) bool {
	arg, ok := firstCallArg(wholeExpr(expr), javaParse)
	for ok && arg != v {
		arg, ok = firstCallArg(arg, javaDecode)
	}
	return ok
}

// firstCallArg returns the first argument of expr when expr is exactly one
// call matched by call.
func firstCallArg(expr string, call *regexp.Regexp) (string, bool) {
	loc := call.FindStringIndex(expr)
	if len(loc) < 2 || matchParen(expr, loc[1]-1) != len(expr)-1 {
		return "", false
	}
	args := splitTopLevelArgs(expr[loc[1] : len(expr)-1])
	if len(args) == 0 {
		return "", false
	}
	return strings.TrimSpace(args[0]), true
}

// javaCopySlot is the argument a bean-copy call reads from: Spring's
// copyProperties(source, target, ...), Apache Commons' (dest, orig).
var javaCopySlot = map[string]int{
	"org.springframework.beans.BeanUtils.copyProperties":        0,
	"org.apache.commons.beanutils.BeanUtils.copyProperties":     1,
	"org.apache.commons.beanutils.PropertyUtils.copyProperties": 1,
}

// massAssignSlots are the sinks whose first argument is the record written
// to, not the data written: Object.assign(target, ...sources),
// repository.merge(entity, ...sources).
var massAssignSlots = map[string]bool{"Object.assign": true, "merge": true}

// massAssignmentReaches reports whether, at a mass-assignment sink, the
// tainted variable v is whole, is passed whole (not one of its fields), and
// is passed where data is written -- on a receiver that writes records.
func massAssignmentReaches(lang string, sink *taint.Sink, rawCall string, info taint.SinkArgInfo, v string, ti taintInfo) bool {
	if sink.Call == "setattr" {
		// setattr(obj, name, value): the NAME drawn from a raw request
		// mapping (whole: see itemsOfWhole) lets the client set any
		// attribute. Names from a validated model dump are its declared
		// fields.
		return ti.whole && len(info.PositionalVars) > 1 && slices.Contains(info.PositionalVars[1], v)
	}
	if sink.Call == "setPropertyValue" {
		// BeanWrapper.setPropertyValue(name, value): a property NAME from the
		// request -- a map key, or one parameter -- sets whichever field the
		// client picks.
		return len(info.PositionalArgs) >= 2 && slices.Contains(info.PositionalVars[0], v)
	}
	if slot, ok := javaCopySlot[sink.Call]; ok {
		return ti.whole && slot < len(info.PositionalArgs) &&
			(inlineOperandName(slot) == v || usedWhole(info.PositionalArgs[slot], v))
	}
	// An inline argument may hold the whole request as a write's data option
	// without being it.
	inData := func(slot int) bool {
		return inlineOperandName(slot) == v && len(info.PositionalArgs[slot]) <= maxReadExpr &&
			writesDataOption(lang, rawCall, info.PositionalArgs[slot])
	}
	merged := func(arg string) string {
		if len(arg) > maxReadExpr { // read again for each tainted value in it
			return arg
		}
		return mergeAsSpread(arg)
	}
	if !ti.whole && lang != "javascript" {
		return false
	}
	key := canonicalSuffix(sink.Call)
	first := 0
	switch {
	case sink.Call == "Object.assign":
		first = 1 // Object.assign(target, ...sources)
	case lang == "javascript" && (key == "set" || key == "values"):
		if !builderWrite(rawCall) {
			return false // Map.set, res.set, Object.values: not a write
		}
	case lang == "javascript" && !writesRecords(rawCall):
		return false // the application's own service or another object
	case massAssignSlots[key] || massAssignSlots[sink.Call]:
		first = 1
	}
	for slot := first; slot < len(info.PositionalArgs); slot++ {
		if inData(slot) || ti.whole && (inlineOperandName(slot) == v || usedWhole(merged(info.PositionalArgs[slot]), v)) {
			return true
		}
	}
	return false
}

// usedWhole reports whether the argument text passes v itself -- bare or
// spread -- rather than reading from it: `dto` and `...dto` are whole,
// `dto.name`, `dto["name"]` and `dto()` are not.
func usedWhole(arg, v string) bool {
	for i := 0; i+len(v) <= len(arg); {
		j := strings.Index(arg[i:], v)
		if j < 0 {
			return false
		}
		at := i + j
		end := at + len(v)
		i = end
		if at > 0 && isIdentPart(arg[at-1]) || end < len(arg) && isIdentPart(arg[end]) {
			continue // part of a longer name
		}
		if at > 0 && arg[at-1] == '.' && (at < 3 || arg[at-3:at] != "...") {
			continue // an attribute of something else
		}
		next := strings.TrimLeft(arg[end:], " \t")
		if strings.HasPrefix(next, ".") || strings.HasPrefix(next, "[") || strings.HasPrefix(next, "?.") || strings.HasPrefix(next, "(") {
			continue // a field, an index or a call on it
		}
		prev := strings.TrimRight(arg[:at], " \t")
		if strings.HasPrefix(next, ":") && (strings.HasSuffix(prev, "{") || strings.HasSuffix(prev, ",")) {
			continue // an object key named like the variable
		}
		if insideCall(arg[:at]) {
			continue // handed to a call, which may narrow it: pick(dto, ['name'])
		}
		if v != "data" && innermostOpen(arg[:at]) == '{' && (strings.HasSuffix(prev, "{") || strings.HasSuffix(prev, ",")) {
			continue // a shorthand property: one column, { userId, details } (Prisma's { data } is the row)
		}
		return true
	}
	return false
}

// innermostOpen returns the innermost bracket the text leaves open, or 0.
func innermostOpen(before string) byte {
	var open []byte
	for i := 0; i < len(before); i++ {
		switch c := before[i]; c {
		case '(', '[', '{':
			open = append(open, c)
		case ')', ']', '}':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
	}
	if len(open) == 0 {
		return 0
	}
	return open[len(open)-1]
}

// insideCall reports whether the text that ends where a name begins leaves a
// call's argument list open: `pick(` or `f(a, ` -- not a grouping parenthesis
// `(dto as X)`.
func insideCall(before string) bool {
	var open []int
	for i := 0; i < len(before); i++ {
		switch before[i] {
		case '(':
			open = append(open, i)
		case ')':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
	}
	for _, i := range open {
		head := strings.TrimRight(before[:i], " \t")
		if head != "" && (isIdentPart(head[len(head)-1]) || head[len(head)-1] == ')' || head[len(head)-1] == ']') {
			return true
		}
	}
	return false
}

// dataLayerReceiver names what writes records: a model class (User.create),
// a repository or model object, Prisma, a query builder or entity manager.
var dataLayerReceiver = regexp.MustCompile(`(?i)(?:repo|repository|model|collection)$|^(?:db|knex|em|manager|entitymanager|datasource|tx|trx)$`)

// writesRecords reports whether a create/update/save call is made on the data
// layer rather than on the application's own service: `this.dealsService.update`
// hands the DTO on, and the service's own write is judged where it happens.
func writesRecords(rawCall string) bool {
	segs := strings.Split(rawCall, ".")
	if len(segs) < 2 {
		return false
	}
	for _, s := range segs[:len(segs)-1] {
		if s == "prisma" {
			return true
		}
	}
	recv := segs[len(segs)-2]
	if recv == "" {
		return false
	}
	if recv[0] >= 'A' && recv[0] <= 'Z' {
		return true // a model class: User.create, Deal.findByIdAndUpdate
	}
	return dataLayerReceiver.MatchString(recv)
}

// builderWriteStep is the query-builder step whose argument is the row
// written: update(table).set(row), insert(table).values(row).
var builderWriteStep = map[string][]string{"set": {"update", "updateTable"}, "values": {"insert", "insertInto"}}

// builderWrite reports whether a set/values call ends a query-builder write
// chain on the data layer -- db.update(t).set(row), tx.insert(t).values(row)
// (Drizzle), db.updateTable(t).set(row), db.insertInto(t).values(row)
// (Kysely) -- rather than Map.set, res.set or an immutable state update.
func builderWrite(rawCall string) bool {
	segs := strings.Split(rawCall, ".")
	n := len(segs)
	if n < 3 || !slices.Contains(builderWriteStep[segs[n-1]], segs[n-2]) {
		return false
	}
	return dataLayerReceiver.MatchString(segs[n-3])
}

// wholeBinding decides whole-ness for a statement bound from a source: a
// field binding (destructuring, a loop target) is whole only as the keys of a
// whole mapping; any other binding when its expression is the whole object.
func wholeBinding(lang string, st *taint.Statement, src taint.Source, tainted map[string]taintInfo) bool {
	if st.FieldBinding {
		return itemsOfWhole(lang, st.Expr, tainted)
	}
	if parsesClientString(st.Expr, tainted) {
		return true
	}
	return isWholeSource(lang, src, st.Expr)
}

// apacheBeanImport is an import of Apache Commons' bean utilities, whose
// copyProperties takes (dest, orig) -- the reverse of Spring's.
var apacheBeanImport = regexp.MustCompile(`(?m)^\s*import\s+org\.apache\.commons\.beanutils\.(BeanUtils|PropertyUtils|\*)\s*;`)

// applyJavaBeanCopies records a bean copy written by its simple class name
// under its qualified one, which decides the slot read from. Java imports are
// not expanded into call chains, so `BeanUtils.copyProperties(a, b)` names no
// library on its own: an Apache Commons import makes it Apache's, anything
// else Spring's (42 of 44 imports across the RealVuln corpus).
func applyJavaBeanCopies(drafts []unitDraft, content []byte) {
	apache := map[string]bool{}
	for _, m := range apacheBeanImport.FindAllSubmatch(content, -1) {
		if c := string(m[1]); c == "*" {
			apache["BeanUtils"], apache["PropertyUtils"] = true, true
		} else {
			apache[c] = true
		}
	}
	for i := range drafts {
		for j := range drafts[i].stmts {
			st := &drafts[i].stmts[j]
			for _, call := range st.calls {
				class, ok := strings.CutSuffix(call, ".copyProperties")
				if !ok || (class != "BeanUtils" && class != "PropertyUtils") {
					continue
				}
				qualified := "org.springframework.beans.BeanUtils.copyProperties"
				if apache[class] {
					qualified = "org.apache.commons.beanutils." + call
				} else if class == "PropertyUtils" {
					continue // Spring has no PropertyUtils
				}
				st.calls = append(st.calls, qualified)
				if info, ok := st.sinkArgs[call]; ok {
					st.sinkArgs[qualified] = info
				}
				break
			}
		}
	}
}

// nullTernary is the arms of `cond ? null : value` or `cond ? value : null`,
// the guard around a parse that may have nothing to parse. The Java
// extractor records a ternary binding without its condition.
var nullTernary = regexp.MustCompile(`^(?:null\s*:\s*(.+)|(.+?)\s*:\s*null)$`)

// receiverChain is what may precede a call whose result is the value: no
// receiver, `this.`, or a dotted name.
var receiverChain = regexp.MustCompile(`^(?:\w+\.)*$`)

// resultOf reports whether expr's value is the result of the call rawCall
// itself -- `readDraft(raw)`, `c ? null : readDraft(raw)` -- and not
// something read from it (`readDraft(raw).getAddress()`).
func resultOf(expr, rawCall string) bool {
	e := wholeExpr(expr)
	if m := nullTernary.FindStringSubmatch(e); m != nil {
		e = wholeExpr(m[1] + m[2])
	}
	name := rawCall[strings.LastIndex(rawCall, ".")+1:]
	at := strings.Index(e, name+"(")
	if at < 0 || matchParen(e, at+len(name)) != len(e)-1 {
		return false
	}
	return receiverChain.MatchString(e[:at])
}
