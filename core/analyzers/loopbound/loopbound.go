// Package loopbound reports a count taken from the request that bounds a loop
// or sizes an allocation with no upper limit (CWE-400, CWE-606, CWE-770).
//
// THE PROPOSITION. DOS-001 claims that a name N takes its value from the
// request -- a query or body field, a header, a path segment, or a parameter
// a framework binds from one of those (Spring @RequestParam int, ASP.NET
// [FromQuery] int, a FastAPI route's int parameter, a NestJS @Query()) -- and
// that N, with no cap in between, then
//
//	bounds a loop:        for (i = 0; i < N; i++), range(N), N.times,
//	                      IntStream.range(0, N), Enumerable.Range(0, N),
//	                      0 until N, repeat(N)
//	sizes an allocation:  new Array(N), Array.from({length: N}), new T[N],
//	                      make([]T, N), [x] * N, str_repeat(s, N),
//	                      array_fill(0, N, v), "x".repeat(N)
//
// The caller picks how much CPU, memory, database work or outbound mail one
// request costs. A count of 50,000,000 is one query string away.
//
// WHAT IS NOT REPORTED. A cap on the way: min()/Math.min/clamp/coerceAtMost in
// the statement that reads N, a validator bound (FastAPI le=/lt=, @Max, zod
// .max()), a comparison of N against a named limit or a number of two or more
// digits before the loop, or a loop header that also stops on something else
// (i < N && i < rows.length). A request-supplied collection being iterated is
// not a count and is not reported; a count passed into another function and
// bounded there is not seen by this reader.
package loopbound

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is DOS-001.
const RuleID = "DOS-001"

// window is how many lines after the read a sink may sit and still be the same
// handler's loop.
const window = 60

// Analyzer reports request-controlled loop bounds and allocation sizes.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Request-controlled loop bound or allocation size: a count read from the query, body, a header or a bound request parameter " +
			"bounds a loop or sizes an array, buffer or string with no upper limit, so one request decides how much CPU, memory or database work it costs (CWE-400)",
		Severity: findings.SeverityMedium,
		// Medium: the read and the loop are both in the source; whether a
		// limit is enforced somewhere this reader does not see (a proxy, a
		// schema in another file) is not proven.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"denial-of-service", "resource-exhaustion", "cwe-400", "cwe-606", "cwe-770", "owasp-a04"},
		Remediation: "Cap the count before it is used: clamp it to a documented maximum (Math.min(n, MAX), min(n, MAX), coerceAtMost(MAX)) " +
			"or reject the request when it exceeds one (FastAPI Query(le=MAX), @Max(MAX), zod .max(MAX)). " +
			"Paginate work that would otherwise grow with the count, and bound the total rows or messages one request may create.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/400.html",
			"https://cwe.mitre.org/data/definitions/606.html",
			"https://cwe.mitre.org/data/definitions/770.html",
			"https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
		},
		Metadata: map[string]string{"cwe": "CWE-400"},
	})
	return rs
}

// ScanArtifacts reports request-controlled bounds.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if specFor(lang) == nil || strings.HasSuffix(art.Path, ".d.ts") || source.IsTestPath(art.Path) {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil || source.IsGenerated(content) {
			continue
		}
		for _, f := range ScanFile(art.Path, lang, content) {
			fs.Add(f)
		}
	}
	return fs, nil
}

// taint is one read of the request into a name.
type taint struct {
	name string
	at   int // offset of the statement
	end  int // offset after the statement that reads it
}

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	spec := specFor(lang)
	if spec == nil || !mayRead(lang, spec, content) {
		return nil
	}
	code := string(lexctx.MaskNonCode(lang, content))
	byName := map[string][]taint{}
	for _, t := range tainted(lang, spec, code) {
		byName[t.name] = append(byName[t.name], t)
	}
	if len(byName) == 0 {
		return nil
	}
	for _, ts := range byName {
		sort.SliceStable(ts, func(i, j int) bool { return ts[i].at < ts[j].at })
	}

	type hit struct {
		at   int
		name string
	}
	var hits []hit
	for _, re := range spec.sinks {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			name := code[m[2]:m[3]]
			if !boundary(code, m[3]) {
				continue
			}
			key := strings.TrimPrefix(name, "$")
			ts := byName[key]
			if len(ts) == 0 {
				continue
			}
			if header := loopHeader(code, m[0], m[1]); strings.Contains(header, "&&") || andWord.MatchString(header) {
				continue // i < n && i < rows.length stops on the other bound too
			}
			t, ok := nearestBefore(code, ts, m[0])
			if !ok {
				continue
			}
			between := code[min(t.end, m[0]):m[0]]
			if spec.scope.MatchString(between) || capped(name, between) {
				continue
			}
			hits = append(hits, hit{at: m[0], name: key})
		}
	}

	sort.Slice(hits, func(i, j int) bool { return hits[i].at < hits[j].at })
	var out []findings.Finding
	seen := map[int]bool{}
	for _, h := range hits {
		line := lexctx.LineForOffset(content, h.at)
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, findings.Finding{
			RuleID:     RuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message: "Request-controlled loop bound: " + h.name + " is read from the request and bounds this loop or allocation with no upper limit, " +
				"so the caller decides how much work one request costs (CWE-400)",
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: map[string]string{"cwe": "CWE-400", "language": lang.String()},
		})
	}
	return out
}

// mayRead is a cheap prefilter: a file with no request read and no bound
// parameter cannot match.
func mayRead(lang lexctx.Lang, spec *langSpec, content []byte) bool {
	switch {
	case spec.src.Match(content):
		return true
	case spec.param != nil && spec.param.Match(content):
		return true
	}
	return lang == lexctx.LangPython && pyRoute.Match(content)
}

var andWord = regexp.MustCompile(`\band\b`)

// boundary reports whether the captured name ends there: n, not n.length,
// n[0] or n().
func boundary(s string, i int) bool {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i >= len(s) {
		return true
	}
	switch s[i] {
	case '.':
		// Ruby n.times and n.to_i.times are the sink itself.
		return strings.HasPrefix(s[i:], ".times") || strings.HasPrefix(s[i:], ".to_i")
	case '[', '(':
		return false
	}
	return true
}

// loopHeader returns the condition text of a for/while sink, or "".
func loopHeader(s string, start, end int) string {
	head := s[start:end]
	if !strings.HasPrefix(head, "for") && !strings.HasPrefix(head, "while") {
		return ""
	}
	stop := end
	for stop < len(s) && s[stop] != '\n' && s[stop] != '{' && s[stop] != ':' {
		stop++
	}
	return s[start:stop]
}

// nearestBefore returns the latest read of the name that precedes the sink
// within the window.
func nearestBefore(s string, ts []taint, sink int) (taint, bool) {
	i := sort.Search(len(ts), func(i int) bool { return ts[i].at >= sink }) - 1
	if i < 0 {
		return taint{}, false
	}
	for at, lines := ts[i].at, 0; ; lines++ {
		nl := strings.IndexByte(s[at:sink], '\n')
		if nl < 0 {
			workcount.Add(workcount.Rescan, sink-at)
			break
		}
		workcount.Add(workcount.Rescan, nl+1)
		at += nl + 1
		if lines == window {
			return taint{}, false // every other one is farther still
		}
	}
	for i > 0 && ts[i-1].at == ts[i].at {
		i-- // the first of those read by the same statement
	}
	return ts[i], true
}

// capped reports whether the text between the read and the sink limits the
// name: min(n, MAX), clamp(n), n > MAX, MAX < n, coerceAtMost.
func capped(name, between string) bool {
	v := regexp.QuoteMeta(name)
	lead := `\b`
	if strings.HasPrefix(name, "$") {
		lead = ``
	}
	for _, p := range []string{
		`\b(?:Math\s*\.\s*)?min\s*\([^()]*` + lead + v + `\b`,
		`\bclamp\w*\s*\([^()]*` + lead + v + `\b`,
		lead + v + `\s*\.\s*coerce(?:AtMost|In)\b`,
		lead + v + `\s*>=?\s*(?:[A-Za-z_][\w.]*|\d{2,})`,
		`(?:[A-Za-z_][\w.]*|\d{2,}|[)\]])\s*<=?\s*` + lead + v + `\b`,
	} {
		if regexp.MustCompile(p).MatchString(between) {
			return true
		}
	}
	return false
}

// capInStatement: the read itself is clamped or validated.
var capInStatement = regexp.MustCompile(`\b(?:Math\s*\.\s*)?min\s*\(|\bclamp\w*\s*\(|\bcoerce(?:AtMost|In)\b|\b(?:le|lt)\s*=|@Max\b|@Range\b|\.\s*(?:max|lte)\s*\(`)

// convert is a numeric conversion that carries a read into a new name.
var convert = regexp.MustCompile(`\b(?:int|parseInt|Number|parseFloat|toInt\w*|toLong\w*|parseLong|Atoi|ParseInt|ParseUint|to_i|intval|Parse|ToInt32|ToInt64|Integer|Long|valueOf)\b`)

// statementEnd returns the end of the statement starting at i: the next ';'
// for brace languages (bounded), else the end of the line.
func statementEnd(lang lexctx.Lang, s string, i int) int {
	nl := strings.IndexByte(s[i:], '\n')
	if nl < 0 {
		nl = len(s) - i
	}
	switch lang {
	case lexctx.LangJavaScript, lexctx.LangJava, lexctx.LangCSharp, lexctx.LangPHP:
		if semi := strings.IndexByte(s[i:], ';'); semi >= 0 && semi < 600 {
			return i + semi
		}
	}
	return i + nl
}

// tainted returns every name in the file that takes its value from the
// request, uncapped at the read.
func tainted(lang lexctx.Lang, spec *langSpec, s string) []taint {
	var out []taint
	var zod map[string]bool
	if lang == lexctx.LangJavaScript {
		zod = zodCapped(s)
	}
	addSpan := func(name string, at, end int) {
		if name == "_" || stopName[name] || capInStatement.MatchString(s[at:end]) {
			return
		}
		if zod[name] {
			return // zod schema caps the field
		}
		out = append(out, taint{name: name, at: at, end: end})
	}
	add := func(name string, at int) { addSpan(name, at, statementEnd(lang, s, at)) }
	direct := map[string]bool{} // names read straight from the request
	directAt := map[int]bool{}  // the assignments that did so
	for _, m := range spec.assign.FindAllStringSubmatchIndex(s, -1) {
		rhs := s[m[4]:m[5]]
		if strings.HasPrefix(rhs, "=") {
			continue // ==
		}
		if spec.src.MatchString(rhs) {
			name := s[m[2]:m[3]]
			add(name, m[0])
			direct[name] = true
			directAt[m[0]] = true
		}
	}
	if lang == lexctx.LangJavaScript {
		for _, m := range jsDestructure.FindAllStringSubmatchIndex(s, -1) {
			if !spec.src.MatchString(s[m[4]:m[5]]) {
				continue
			}
			for _, part := range strings.Split(s[m[2]:m[3]], ",") {
				part, _, _ = strings.Cut(part, "=")
				if _, after, ok := strings.Cut(part, ":"); ok {
					part = after
				}
				part = strings.TrimSpace(part)
				if ident.MatchString(part) {
					add(part, m[0])
					direct[part] = true
				}
			}
		}
	}
	// one hop: n = parseInt(raw) where raw was read from the request
	if len(direct) > 0 {
		for _, m := range spec.assign.FindAllStringSubmatchIndex(s, -1) {
			name, rhs := s[m[2]:m[3]], s[m[4]:m[5]]
			if directAt[m[0]] || strings.HasPrefix(rhs, "=") || !convert.MatchString(rhs) {
				continue
			}
			if namesOneOf(rhs, direct) {
				add(name, m[0])
			}
		}
	}
	if spec.param != nil {
		for _, m := range spec.param.FindAllStringSubmatchIndex(s, -1) {
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] >= 0 {
					addSpan(s[m[g]:m[g+1]], m[0], m[1])
					break
				}
			}
		}
	}
	if lang == lexctx.LangPython {
		fastAPIParams(s, addSpan)
	}
	return out
}

var (
	zodField = regexp.MustCompile(`([\w$]+)\s*:\s*z\s*\.`)
	zodCap   = regexp.MustCompile(`\.\s*(?:max|lte|lt)\s*\(`)
	word     = regexp.MustCompile(`[\w$]+`)
)

// maxFieldName is the longest field name of which the ends count too.
const maxFieldName = 256

// zodCapped returns the names a zod schema in the file limits:
// `count: z.number().max(100)`. The limit has to follow before the next comma,
// brace or line. Fields, limits and those three are walked side by side, so a
// long line with many fields is read once.
func zodCapped(s string) map[string]bool {
	capped := map[string]bool{}
	fields := zodField.FindAllStringSubmatchIndex(s, -1)
	if len(fields) == 0 {
		return capped
	}
	workcount.Add(workcount.Rescan, 2*len(s))
	limits, stop := zodCap.FindAllStringIndex(s, -1), 0
	for _, m := range fields {
		for len(limits) > 0 && limits[0][0] < m[1] {
			limits = limits[1:]
		}
		if len(limits) == 0 {
			return capped
		}
		from := max(stop, m[1])
		for stop = from; stop < limits[0][0] && s[stop] != ',' && s[stop] != '}' && s[stop] != '\n'; {
			stop++
		}
		workcount.Add(workcount.Rescan, stop-from)
		if stop < limits[0][0] {
			continue
		}
		// `a$count` limits count as well, at every place a name can start.
		name := s[m[2]:m[3]]
		for i := range name {
			if (i > 0 && name[i-1] != '$') != (name[i] != '$') {
				workcount.Add(workcount.Rescan, len(name)-i)
				capped[name[i:]] = true
			}
			if len(name) > maxFieldName {
				break
			}
		}
	}
	return capped
}

// namesOneOf reports whether code uses one of names, a `$` before it or not.
func namesOneOf(code string, names map[string]bool) bool {
	workcount.Add(workcount.Rescan, len(code))
	for _, w := range word.FindAllString(code, -1) {
		if names[w] || names[strings.TrimPrefix(w, "$")] {
			return true
		}
	}
	return false
}

// fastAPIParams taints the int parameters of a function registered as a
// route (@router.get, @app.post, ...): FastAPI binds them from the query.
func fastAPIParams(s string, add func(string, int, int)) {
	for _, m := range pyRoute.FindAllStringIndex(s, -1) {
		d := pyDef.FindStringSubmatchIndex(s[m[1]:])
		if len(d) < 4 || strings.Count(s[m[1]:m[1]+d[0]], "\n") > 8 {
			continue
		}
		params := s[m[1]+d[2] : m[1]+d[3]]
		base := m[1] + d[2]
		for _, p := range pyIntParam.FindAllStringSubmatchIndex(params, -1) {
			dflt := ""
			if p[4] >= 0 {
				dflt = params[p[4]:p[5]]
			}
			if strings.Contains(dflt, "Depends") {
				continue
			}
			add(params[p[2]:p[3]], base+p[0], base+p[1])
		}
	}
}

var (
	ident         = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	jsDestructure = regexp.MustCompile(`\b(?:const|let|var)\s*\{([^{}]*)\}\s*(?::[^=;]+)?=\s*([^;\n]+)`)
	pyRoute       = regexp.MustCompile(`(?m)^[ \t]*@\w+(?:\.\w+)*\.(?:get|post|put|patch|delete|api_route|route)\s*\(`)
	pyDef         = regexp.MustCompile(`(?:async\s+)?def\s+\w+\s*\(((?:[^()]|\([^()]*\))*)\)`)
	pyIntParam    = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*:\s*(?:int|Optional\s*\[\s*int\s*\]|int\s*\|\s*None)\s*(=\s*[^,()]*(?:\([^()]*\))?)?`)
)

// stopName are names too generic to be a count read from the request.
var stopName = map[string]bool{
	"self": true, "this": true, "req": true, "res": true, "request": true, "response": true,
	"body": true, "query": true, "params": true, "ctx": true, "err": true, "ok": true,
}
