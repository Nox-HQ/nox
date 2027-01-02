// Package sqltext reports SQL text built from a value that is not a constant
// and run as a query (SQLI-001, CWE-89).
//
// TAINT-001 reports SQL injection when it can trace a request value to the
// query. The RealVuln development split showed where that stops: 40 SQL
// injections went unreported, nearly all one shape -- a service or DAO method
// handed a name, an id or a filter map by a controller in another file,
// interpolating it into `SELECT ... WHERE x = '${value}'` and running it with
// query/execute/$queryRawUnsafe/createNativeQuery. The value's origin is a
// file away; the hazard is on the line: the database parses whatever the
// string holds.
//
// So this reader states the sink, not the flow: a string that holds SQL
// keywords and a value spliced into it (concatenation, an f-string, %- or
// .format formatting, a template, Sprintf), on a statement that runs a query,
// or assigned to a name a query call takes within the next lines. Also: a raw
// fragment handed to a builder (sql.raw(`...${v}`), qb.andWhere(`a.${f} =
// '${v}'`)), and a quoted comparison against a template value (= '${v}') in a
// file that runs raw queries. Not reported: constants, placeholders, clause
// fragments (where, orderBy, columns -- composed from allowlists in the code
// the dev split showed), tagged templates (sql`...${v}` parameterizes v), and
// XPath predicates.
package sqltext

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is SQLI-001.
const RuleID = "SQLI-001"

// Analyzer reports SQL text built from non-constant values.
type Analyzer struct{ deg *degrade.Degradations }

// Option configures an Analyzer.
type Option func(*Analyzer)

// WithDegradations has the analyzer say which files it could read only in part.
func WithDegradations(d *degrade.Degradations) Option { return func(a *Analyzer) { a.deg = d } }

// NewAnalyzer constructs the analyzer.
func NewAnalyzer(opts ...Option) *Analyzer {
	a := &Analyzer{}
	for _, o := range opts {
		o(a)
	}
	return a
}

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "SQL built from a value that is not a constant: a query string assembled by concatenation, an f-string, " +
			"%/format formatting, a template or Sprintf is run with query/execute/$queryRawUnsafe/createNativeQuery or handed " +
			"to a query builder as raw text, so quotes or SQL in the value change the query (CWE-89)",
		Severity: findings.SeverityHigh,
		// Medium: the spliced value and the query call are read from the
		// code; whether every value reaching it is trusted is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"sql-injection", "sql", "cwe-89", "owasp-a03"},
		Remediation: "Pass values as bind parameters, never as text: a %s or ? placeholder with the values as the second " +
			"argument of execute/query, PreparedStatement with ?, setParameter on a JPA query, $1 with a values array in " +
			"node-postgres, Prisma's tagged $queryRaw, Drizzle's sql tag. Identifiers (a column, a sort order) cannot be bound: map them through " +
			"an allowlist in the code.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/89.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-89"},
	})
	return rs
}

// ScanArtifacts reports SQL text built from non-constant values.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	var packages goPackages
	var unread []string
	for _, art := range artifacts {
		if lexctx.LangFromPath(art.Path) == lexctx.LangGo {
			packages.add(art.Path, art.AbsPath)
		}
	}
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if !langs[lang] || skipped(art.Path) {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil || source.IsGenerated(content) {
			continue
		}
		found, all := scanFile(art.Path, lang, content, &packages)
		if !all {
			unread = append(unread, art.Path)
		}
		for _, f := range found {
			fs.Add(f)
		}
	}
	if len(unread) > 0 && a.deg != nil {
		slices.Sort(unread)
		names := strings.Join(unread[:min(3, len(unread))], ", ")
		if more := len(unread) - 3; more > 0 {
			names += fmt.Sprintf(" and %d more", more)
		}
		a.deg.Add("sql_reading", fmt.Sprintf("SQLI-001 read only the lines of %d Go file(s), because their syntax takes too long to follow: %s", len(unread), names),
			"queries in backticks or kept with := may be missing there")
	}
	return fs, nil
}

var langs = map[lexctx.Lang]bool{
	lexctx.LangPython: true, lexctx.LangJavaScript: true, lexctx.LangJava: true, lexctx.LangKotlin: true,
	lexctx.LangGo: true, lexctx.LangCSharp: true, lexctx.LangPHP: true, lexctx.LangRuby: true,
}

var operatorDirs = map[string]bool{
	"node_modules": true, "vendor": true, "dist": true, "build": true, "test": true, "tests": true, "__tests__": true,
	"spec": true, "e2e": true, "scripts": true, "tools": true, "example": true, "examples": true, "site-packages": true,
	"frontend": true, "client": true, "migration": true, "migrations": true, "seed": true, "seeds": true,
	"seeders": true, "fixtures": true, "testdata": true, "third_party": true,
}

// skipped is test, build, operator and seed code: migrations and seed
// scripts build SQL from the developer's own constants.
func skipped(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.HasSuffix(norm, ".d.ts") || strings.HasSuffix(norm, ".min.js") || source.IsTestPath(path) {
		return true
	}
	segs := strings.Split(norm, "/")
	if strings.HasPrefix(segs[len(segs)-1], "seed") {
		return true
	}
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] {
			return true
		}
	}
	return false
}

var (
	// sqlText is SQL keywords in the order a statement uses them.
	sqlText = regexp.MustCompile(`(?i)\b(?:select\s[\s\S]{0,200}?\sfrom\s|insert\s+into\b|update\s+[\w."` + "`" + `\[\]]+\s+set\b|delete\s+from\b|where\s+[\w."` + "`" + `]+\s*(?:=|like\b|in\b|<|>))`)

	// interp is a value spliced into the SQL text: the first group is the value.
	interp = []*regexp.Regexp{
		regexp.MustCompile(`\bf(?:'''|"""|"|')[^\n]*?\{\s*([A-Za-z_][\w.\[\]'"]*)[^}]*\}`),                // Python f-string
		regexp.MustCompile(`["']\s*%\s*\(?\s*([A-Za-z_][\w.]*)`),                                          // "..." % x
		regexp.MustCompile(`["']\s*\.format\s*\(\s*([A-Za-z_][\w.]*)`),                                    // "...".format(x)
		regexp.MustCompile(`\$\{\s*([A-Za-z_][\w.\[\]'"]*)[^}]*\}`),                                       // `${x}` (JS, Kotlin)
		regexp.MustCompile("[\"'`]\\s*\\+\\s*([A-Za-z_][\\w.]*)"),                                         // "..." + x
		regexp.MustCompile("([A-Za-z_][\\w.]*)\\s*\\+\\s*[\"'`]"),                                         // x + "..."
		regexp.MustCompile(`["']\s*\.\s*\$([A-Za-z_]\w*)`),                                                // PHP "..." . $x
		regexp.MustCompile(`#\{\s*([A-Za-z_][\w.]*)\s*\}`),                                                // Ruby #{x}
		regexp.MustCompile("Sprintf\\s*\\(\\s*[\"`][^\"`]*%[sdv][^\"`]*[\"`]\\s*,\\s*([A-Za-z_][\\w.]*)"), // Go
		regexp.MustCompile(`String\.format\s*\(\s*"[^"]*%s[^"]*"\s*,\s*([A-Za-z_][\w.]*)`),                // Java
	}

	// sink is a call that runs SQL text or hands it to a query builder.
	sink = regexp.MustCompile(`(?:\.|\b)(?:execute|executemany|executescript|executeQuery|executeUpdate|executeLargeUpdate|` +
		`query|queryForList|queryForObject|queryForMap|queryForRowSet|raw|\$queryRawUnsafe|\$executeRawUnsafe|createNativeQuery|` +
		`createQuery|createSQLQuery|prepareStatement|prepareCall|exec|Exec|ExecContext|Query|QueryContext|QueryRow|` +
		`QueryRowContext|rawQuery|execSQL|whereRaw|orderByRaw|havingRaw|selectRaw|run|all|get|prepare|where|andWhere|orWhere|` +
		`having|orderBy|run_sql_query|rows|text)\s*[(<]`)

	// assign is `name =` at the start of a statement, with an optional
	// declaration keyword or type.
	assign = regexp.MustCompile(`^\s*(?:(?:const|let|var|val|final|String|string|auto)\s+)?(?:[\w<>\[\],]+\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w<>\[\]]+\s*)?\+?=(?:[^=]|$)`)

	// safeName is a constant or a placeholder list.
	safeName = regexp.MustCompile(`^(?:[A-Z][A-Z0-9_]*|placeholders?|qmarks|marks|params?|.*(?:Placeholders?|_placeholders?))$`)
	// fragment is a clause the code composes: the dev split showed these
	// built from allowlists or bound parameters.
	fragment = regexp.MustCompile(`(?i)^(?:where\w*|\w*clause\w*|conditions?|filters?|\w*order(?:by)?|sort\w*|joins?|\w*fragment|` +
		`predicates?|columns?|fields|selects?|limit|offset|\w*sql|direction|dir|asc|desc)$`)
	// sizeOrName is a value's type name, size or length: not text a caller wrote.
	sizeOrName = regexp.MustCompile(`\.(?:getClass|getName|getSimpleName|name|length|size)\b`)
	// tagged is the end of a template tag (sql`, Prisma.sql`, sql<number>`).
	tagged = regexp.MustCompile(`[\w.]\s*(?:<[^<>\n]*>)?\s*$`)
	// openCall is a line ending inside a call's argument list.
	openCall = regexp.MustCompile(`[(<>]\s*$`)

	// rawTemplate is raw SQL handed to a builder with a value interpolated.
	rawTemplate = regexp.MustCompile("\\b(?:sql|Prisma|knex|db)\\.raw\\s*\\(\\s*`[^`]*\\$\\{\\s*([A-Za-z_][\\w.]*)")
	// whereTemplate is a builder's where/having/order clause given as a
	// template with a value interpolated.
	whereTemplate = regexp.MustCompile("\\.(?:where|andWhere|orWhere|having|andHaving|orHaving|whereRaw|orderByRaw|havingRaw)\\s*\\(\\s*`[^`]*\\$\\{\\s*([A-Za-z_][\\w.]*)")
	// quotedCompare is a template value quoted as an SQL string: = '${v}'.
	quotedCompare = regexp.MustCompile(`(?i)(?:=|\blike|<>|!=)\s*'%?\$\{\s*([A-Za-z_][\w.]*)`)
	// rawSink is a file that runs raw SQL text.
	rawSink = regexp.MustCompile(`\$queryRawUnsafe|\$executeRawUnsafe|\.query\s*\(|\.execute\s*\(|\.raw\s*\(`)
	// xpath is an XPath predicate, which quotes values the same way.
	xpath = regexp.MustCompile(`\[@\w+\s*=|//\w+\[`)
)

var skipRoots = map[string]bool{
	"int": true, "len": true, "Number": true, "join": true, "sql": true, "query": true,
	"q": true, "RandomStringUtils": true, "Math": true, "System": true, "LocalDate": true, "Instant": true,
}

// ScanFile returns the findings in one source file, read on its own.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	out, _ := scanFile(path, lang, content, nil)
	return out
}

// scanFile is ScanFile with the other Go files of the scan, for what a Go file's neighbors declare.
// all is false if the second reading of a Go file was too much work, see maxWork.
var scanFile = func(path string, lang lexctx.Lang, content []byte, neighbors *goPackages) ([]findings.Finding, bool) {
	return scanWithTextProof(path, lang, content, neighbors, true)
}

func scanWithTextProof(path string, lang lexctx.Lang, content []byte, neighbors *goPackages, prove bool) (out []findings.Finding, all bool) {
	if !langs[lang] || skipped(path) {
		return nil, true
	}
	text := string(content)
	lines := strings.Split(text, "\n")
	seen := map[int]bool{}
	proof := sync.OnceValue(func() *textProof { return readTextConstants(path, text, lang) })
	starts := sync.OnceValue(func() []int { return offsets(text) })
	if prove && lang != lexctx.LangGo {
		defer func() {
			out = slices.DeleteFunc(out, func(f findings.Finding) bool { return !seen[f.Location.StartLine] })
		}()
	}
	report := func(line int, vals []string, from, to int, prefix ...string) {
		keep, reported := seen[line]
		if !reported {
			out = append(out, finding(path, line, lang, vals))
		}
		seen[line] = keep || !prove || lang == lexctx.LangGo ||
			!proof().onlyQueryText(starts()[from], starts()[to+1], append(vals, prefix...))
	}
	script := sync.OnceValues(func() (*jsTexts, []int) {
		if lang != lexctx.LangJavaScript {
			return nil, nil
		}
		return newJSTexts(path, text), offsets(text)
	})
	if lang == lexctx.LangJavaScript || lang == lexctx.LangKotlin {
		templates(lines, rawSink.MatchString(text), func(line int, vals []string) {
			if texts, at := script(); texts == nil || !texts.only(vals, at[line-1], at[line]) {
				report(line, vals, line-1, line-1)
			}
		})
	}
	if !sqlText.MatchString(text) {
		return out, true
	}
	constants := sync.OnceValue(func() *goConstants {
		if lang != lexctx.LangGo {
			return nil
		}
		if neighbors == nil {
			return newGoConstants(content, func(string) goNames { return nil })
		}
		c := newGoConstants(content, func(pkg string) goNames { return neighbors.of(path, pkg) })
		if c != nil {
			c.beside = func() map[string]bool { return neighbors.quotersOf(path, c.file.Name.Name) }
		}
		return c
	})
	python := sync.OnceValues(func() (*pyTexts, []int) {
		if lang != lexctx.LangPython {
			return nil, nil
		}
		return newPyTexts(path, text), offsets(text)
	})
	fixed := func(vals []string, from, to int) bool {
		if texts, at := python(); texts != nil {
			return texts.only(vals, at[from], at[to+1])
		}
		if texts, at := script(); texts != nil {
			return texts.only(vals, at[from], at[to+1])
		}
		texts := constants()
		return texts.only(vals, from+1, to+1) || texts.quotedRun(from+1, to+1)
	}
	for i := 0; i < len(lines); {
		if !candidate(lines, i) {
			i++
			continue
		}
		stmt, end := statement(lines, i)
		vals := values(stmt)
		if len(vals) == 0 || fixed(vals, i, end) {
			i++
			continue
		}
		if runsHere(lines, i, stmt) {
			report(i+1, vals, i, end)
		} else if at := flowsToSink(lines, i, end); at > 0 {
			// Reported where the query runs: that is the line a taint flow
			// reports, so the yield to TAINT-001 holds.
			report(at, vals, at-1, at-1, assign.FindStringSubmatch(lines[i])[1])
		}
		i = end + 1
	}
	if lang == lexctx.LangGo && sink.MatchString(text) {
		more, all := constants().queriesBeside(seen, func(line int, vals []string) findings.Finding { return finding(path, line, lang, vals) })
		return append(out, more...), all
	}
	return out, true
}

// templates reports raw fragments and quoted template comparisons.
func templates(lines []string, fileRunsRaw bool, report func(int, []string)) {
	for k, l := range lines {
		if comment(l) || xpath.MatchString(l) {
			continue
		}
		m := rawTemplate.FindStringSubmatch(l)
		if m == nil {
			m = whereTemplate.FindStringSubmatch(l)
		}
		if m == nil && fileRunsRaw {
			m = quotedCompare.FindStringSubmatch(l)
		}
		if len(m) > 1 && !safeName.MatchString(m[1]) {
			report(k+1, []string{m[1]})
		}
	}
}

func comment(l string) bool {
	t := strings.TrimSpace(l)
	for _, p := range []string{"//", "#", "*", "/*", "--", "@Query"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// candidate is a line that holds SQL text, or assigns a value whose SQL
// text starts on the next line.
func candidate(lines []string, i int) bool {
	if comment(lines[i]) {
		return false
	}
	if sqlText.MatchString(lines[i]) {
		return true
	}
	return i+1 < len(lines) && sqlText.MatchString(lines[i+1]) && assign.MatchString(lines[i])
}

// runsHere is a statement that is itself a query call, or the argument of
// a call opened on the line above.
func runsHere(lines []string, i int, stmt string) bool {
	if sink.MatchString(stmt) {
		return true
	}
	if i == 0 || !openCall.MatchString(lines[i-1]) {
		return false
	}
	return sink.MatchString(strings.Join(lines[max(0, i-2):i], "\n"))
}

// flowsToSink returns the 1-based line of a query call, within the next 25
// lines, that takes the name the statement assigns; 0 when there is none.
func flowsToSink(lines []string, i, end int) int {
	m := assign.FindStringSubmatch(lines[i])
	if m == nil {
		return 0
	}
	name := srcfile.Quote(m[1])
	use := regexp.MustCompile(`(?:\.|\b)\w*\s*[(<][^\n]{0,80}?\b` + name + `\b`)
	for j := end + 1; j < min(len(lines), end+25); j++ {
		ctx := strings.Join(lines[j:min(len(lines), j+3)], "\n")
		if sink.MatchString(lines[j]) && use.MatchString(ctx) {
			return j + 1
		}
	}
	return 0
}

// statement returns line i and the lines that continue it -- open
// brackets, a trailing operator, or a next line that continues the
// expression -- at most eight lines.
func statement(lines []string, i int) (stmt string, end int) {
	depth := 0
	end = i
	for {
		s := lines[end]
		depth += strings.Count(s, "(") + strings.Count(s, "[") + strings.Count(s, "{") -
			strings.Count(s, ")") - strings.Count(s, "]") - strings.Count(s, "}")
		if end >= len(lines)-1 || end >= i+7 {
			break
		}
		t := strings.TrimRight(s, " \t\r")
		next := strings.TrimSpace(lines[end+1])
		if depth <= 0 && !hasAnySuffix(t, "+", "(", ",", "\\", "=", ".") && !hasAnyPrefix(next, "+", ".", `"`, "'", `f"`, "f'") {
			break
		}
		end++
	}
	return strings.Join(lines[i:end+1], "\n"), end
}

func hasAnySuffix(s string, xs ...string) bool {
	for _, x := range xs {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, xs ...string) bool {
	for _, x := range xs {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

// region is the expression around the literal that holds the SQL: from 60
// characters before its opening quote to the statement's first semicolon.
// A tagged template (sql`...${v}`) binds its values and yields nothing.
func region(stmt string) string {
	loc := sqlText.FindStringIndex(stmt)
	if loc == nil {
		return ""
	}
	q := strings.LastIndexAny(stmt[:loc[0]], "\"'`")
	if q < 0 {
		q = loc[0]
	}
	if stmt[q] == '`' && tagged.MatchString(stmt[max(0, q-30):q]) {
		return ""
	}
	end := len(stmt)
	if semi := strings.IndexByte(stmt[loc[1]:], ';'); semi >= 0 {
		end = loc[1] + semi
	}
	// A template is its own expression: what follows its closing backtick
	// is the call's other arguments (a bind-parameter array), not SQL.
	if stmt[q] == '`' {
		if tick := strings.IndexByte(stmt[loc[1]:], '`'); tick >= 0 && loc[1]+tick < end {
			end = templateEnd(stmt, loc[1]+tick+1, end)
		}
	}
	return stmt[max(0, q-60):end]
}

// concatenated is a `+` joining the template to the next piece of text.
var concatenated = regexp.MustCompile(`^\s*\+\s*`)

// templateEnd extends a template that ends at from across `+` joins to
// further templates or values, up to limit.
func templateEnd(stmt string, from, limit int) int {
	for {
		m := concatenated.FindStringIndex(stmt[from:limit])
		if m == nil {
			return from
		}
		next := from + m[1]
		if next >= limit || stmt[next] != '`' {
			// A value joined by + is part of the SQL text: read to the limit.
			return limit
		}
		tick := strings.IndexByte(stmt[next+1:limit], '`')
		if tick < 0 {
			return limit
		}
		from = next + 1 + tick + 1
	}
}

// values returns the non-constant values spliced into the statement's SQL.
func values(stmt string) []string {
	r := region(sqlArgument(stmt))
	var out []string
	for _, rx := range interp {
		for _, m := range rx.FindAllStringSubmatch(r, -1) {
			if v := m[1]; spliced(v) {
				out = append(out, v)
			}
		}
	}
	return out
}

func spliced(v string) bool {
	root := v
	if k := strings.IndexAny(v, ".["); k >= 0 {
		root = v[:k]
	}
	own := v // without self or this
	if (root == "self" || root == "this") && strings.Contains(v, ".") {
		root = strings.SplitN(v, ".", 3)[1]
		_, own, _ = strings.Cut(v, ".")
	}
	last := v[strings.LastIndexByte(v, '.')+1:]
	member := root != own && root == "schema" // one of its tables, not a value
	return !safeName.MatchString(root) && !skipRoots[root] && !member && !fragment.MatchString(last) && !sizeOrName.MatchString(v)
}

func finding(path string, line int, lang lexctx.Lang, vals []string) findings.Finding {
	names := strings.Join(dedupe(vals), ", ")
	if len(names) > 60 {
		names = names[:60] + "..."
	}
	return findings.Finding{
		RuleID:     RuleID,
		Severity:   findings.SeverityHigh,
		Confidence: findings.ConfidenceMedium,
		Message: "SQL text built from " + names + " is run as a query: a quote or SQL in the value changes the statement; " +
			"bind it as a parameter (CWE-89)",
		Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata: map[string]string{"cwe": "CWE-89", "language": lang.String()},
	}
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
