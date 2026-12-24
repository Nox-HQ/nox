// Package unboundedread reports a request handler's file reading every row of
// a table, or every row a query matches, with no row limit (CWE-400,
// CWE-770).
//
// THE PROPOSITION. DOS-002 claims that a file which declares request handlers
// (a Spring or JAX-RS controller, a servlet, an Express, Fastify or NestJS
// route, a Flask, FastAPI or Django view, a Go net/http, gin, echo or fiber
// handler, an ASP.NET controller, a Laravel controller, a Rails controller,
// an actix or axum handler) contains a database read that returns every row:
//
//	JPA/Spring Data:  repo.findAll(), query.getResultList(), service.list()
//	Prisma/TypeORM:   prisma.user.findMany(), repo.find(), Model.find({})
//	SQLAlchemy:       User.query.all(), db.query(User).all()
//	Django:           Department.objects.all() consumed in the statement
//	GORM:             db.Find(&users)
//	EF Core:          _context.Users.ToListAsync()
//	Eloquent:         User::all()
//	Rails:            @users = User.all
//	Diesel:           users::table.load::<User>(&mut conn)
//
// and that nothing in the statement limits the rows: no limit, take, top,
// page or slice, no setMaxResults, no LIMIT in the query text. The table grows
// with the data, and every request that reaches the read loads all of it into
// memory and sends it over the wire; a table of a million rows is one request
// away from exhausting the process.
//
// WHAT IS NOT REPORTED. A read with a limit or a page in the statement; a read
// in a file that declares no handler (a service may be called by a batch job;
// the handler's own file is where the request meets the read); a lazy query
// (a Django queryset, a Rails relation) assigned to a local name, which the
// code goes on to filter or page, or returned to the framework, which may
// page it (a DRF get_queryset); a JavaScript call on the application's own
// service (this.usersService.findAll()), whose read is in the service's file; a read in a test file. A limit applied by a
// caller in another file is not seen by this reader.
package unboundedread

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is DOS-002.
const RuleID = "DOS-002"

// cwe is the claim, as DOS-001 makes it: uncontrolled resource consumption.
// CWE-770 (allocation without limits) is its child and is in the tags.
const cwe = "CWE-400"

// Analyzer reports unbounded reads in request handlers' files.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Unbounded database read in a request handler's file: every row of a table, or every row a query matches, is loaded with no row limit " +
			"(findAll(), getResultList(), findMany(), .query.all(), Find(&rows), ToListAsync(), ::all(), Model.all), so the cost of a request grows with the table (CWE-400)",
		Severity: findings.SeverityLow,
		// Medium: the read and its missing limit are in the source; how large
		// the table can grow is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"denial-of-service", "resource-exhaustion", "cwe-400", "cwe-770", "owasp-a04"},
		Remediation: "Page the read: accept a page and a page size capped at a documented maximum (Pageable, take/skip, limit/offset, paginate) " +
			"and return one page per request. For an export, stream rows in batches instead of loading them all, or run it as a job.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/400.html",
			"https://cwe.mitre.org/data/definitions/770.html",
			"https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
		},
		Metadata: map[string]string{"cwe": cwe},
	})
	return rs
}

// ScanArtifacts reports unbounded reads.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if specs[lang] == nil || strings.HasSuffix(art.Path, ".d.ts") || source.IsTestPath(art.Path) {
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

// read is one shape of unbounded read. lazy: the language builds the query
// without running it, so an assignment to a local name is not yet a read.
type read struct {
	re   *regexp.Regexp
	lazy bool
	// notRecv: the call's receiver, matched at its start, is not a data
	// source (a Laravel facade: Request::all() reads the request).
	notRecv *regexp.Regexp
}

// langSpec is what one language calls a handler and an unbounded read.
type langSpec struct {
	handler *regexp.Regexp
	reads   []read
	// lineStmt: a statement ends at the end of its line unless the next line
	// continues a method chain (Python, Ruby).
	lineStmt bool
	// delegate: the call's receiver, read up to it, is the application's own
	// service (this.usersService.findAll()), whose method may page; the read,
	// if any, is in that service's file.
	delegate *regexp.Regexp
	// bounded: matched right after the read, the read's own chain reads
	// the rows one at a time (a Mongoose cursor), which no other language's
	// word means: Java's stream() comes after the rows are loaded.
	bounded *regexp.Regexp
	// oneRow: the read's destination holds one row (a Go struct, not a
	// slice), so the read returns at most one.
	oneRow func(code string, at, end int) bool
}

func eager(ps ...string) []read {
	out := make([]read, len(ps))
	for i, p := range ps {
		out[i] = read{re: regexp.MustCompile(p)}
	}
	return out
}

func lazy(p string) read { return read{re: regexp.MustCompile(p), lazy: true} }

var (
	jvmSpec = &langSpec{
		handler: regexp.MustCompile(`@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b|@(?:GET|POST|PUT|PATCH|DELETE|Path)\b|@(?:Get|Post|Put|Patch|Delete)\s*\(|\bextends\s+HttpServlet\b|\brouting\s*\{`),
		reads: eager(
			`\.\s*(?:findAll|listAll|selectAll)\s*\(\s*\)`,
			`\.\s*getResultList\s*\(\s*\)`,
			`\b\w*(?:Service|Mapper|Repository|Repo|Dao|DAO)\s*\.\s*list\s*\(\s*\)`,
			`\.\s*selectList\s*\(\s*null\s*\)`,
		),
	}
	specs = map[lexctx.Lang]*langSpec{
		lexctx.LangJava:   jvmSpec,
		lexctx.LangKotlin: jvmSpec,
		lexctx.LangJavaScript: {
			handler: regexp.MustCompile(`\b(?:app|router|server|fastify|route)\s*\.\s*(?:get|post|put|patch|delete|all|route)\s*\(|\bapi\s*\.\s*(?:get|post|put|patch|delete|all)\s*\(\s*['"\x60][^'"\x60]*['"\x60]\s*,\s*(?:[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*,\s*)*(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|\w+\s*=>)|@(?:Get|Post|Put|Patch|Delete)\s*\(|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+(?:const|async\s+function|function)\s+(?:loader|action)\b|\(\s*req\s*(?::\s*\w+)?\s*,\s*res\b`),
			// A no-argument find is never Array.prototype.find, which needs a
			// callback: it is Mongoose, TypeORM or a driver reading everything.
			reads: eager(
				`\.\s*(?:findMany|findAll)\s*\(\s*\)`,
				`\.\s*find\s*\(\s*(?:\{\s*\})?\s*\)`,
			),
			delegate: regexp.MustCompile(`[Ss]ervice\s*$`),
			// A Mongoose cursor or stream reads one document at a time. It
			// is read on the read's own chain, after any query modifiers:
			// toStream(await Order.find()).stream(res) loads every row first
			// (#1361).
			bounded: regexp.MustCompile(`^(?:\s*\.\s*\w+\s*\((?:[^()]|\([^()]*\))*\))*\s*\.\s*(?:cursor|eachAsync|stream)\s*\(`),
		},
		lexctx.LangPython: {
			handler: regexp.MustCompile(`@\w+\.(?:route|get|post|put|patch|delete|api_route)\s*\(|\bdef\s+\w+\s*\(\s*request\b|\b(?:APIView|ViewSet|ModelViewSet|GenericAPIView)\b|@api_view\b`),
			reads: []read{
				{re: regexp.MustCompile(`\b[A-Z]\w*\.query\.all\s*\(\s*\)`)},
				{re: regexp.MustCompile(`\.query\s*\(\s*[A-Z]\w*\s*\)\s*\.all\s*\(\s*\)`)},
				{re: regexp.MustCompile(`\.scalars\s*\(\s*select\s*\(\s*[A-Z]\w*\s*\)\s*\)\s*\.all\s*\(\s*\)`)},
				lazy(`\b[A-Z]\w*\.objects\.all\s*\(\s*\)`),
			},
			lineStmt: true,
		},
		lexctx.LangGo: {
			handler: regexp.MustCompile(`\bhttp\.ResponseWriter\b|\*gin\.Context\b|\becho\.Context\b|\*fiber\.Ctx\b`),
			reads:   eager(`\.\s*Find\s*\(\s*&\s*\w+\s*\)`),
			oneRow:  goOneRow,
		},
		lexctx.LangCSharp: {
			handler: regexp.MustCompile(`\[Http(?:Get|Post|Put|Patch|Delete)\b|:\s*(?:Controller|ControllerBase|PageModel)\b|\.\s*Map(?:Get|Post|Put|Patch|Delete)\s*\(`),
			reads:   eager(`\b_?\w*(?:[Cc]ontext|[Dd]b)\s*\.\s*[A-Z]\w*\s*(?:\.\s*AsNoTracking\s*\(\s*\)\s*)?\.\s*ToList(?:Async)?\s*\(\s*\)`),
		},
		lexctx.LangPHP: {
			handler: regexp.MustCompile(`\bextends\s+\w*Controller\b|\bRoute::(?:get|post|put|patch|delete|any|match)\s*\(|#\[Route\s*\(`),
			reads: []read{
				{re: regexp.MustCompile(`\b[A-Z]\w*::(?:all|get)\s*\(\s*\)`), notRecv: laravelFacades},
				{re: regexp.MustCompile(`->\s*findAll\s*\(\s*\)`)},
			},
		},
		lexctx.LangRuby: {
			handler: regexp.MustCompile(`<\s*(?:ApplicationController|ActionController::\w+)\b|(?m:^\s*(?:get|post|put|patch|delete)\s+['"]/)`),
			// A relation not chained any further: User.all, not User.all.where.
			reads:    []read{lazy(`(?m)\b[A-Z]\w*\.all\b(?:\s*\(\s*\))?(?:[ \t]*(?:$|[;,)\]}]|\bdo\b))`)},
			lineStmt: true,
		},
		lexctx.LangRust: {
			handler: regexp.MustCompile(`#\[(?:get|post|put|patch|delete)\s*\(|\bweb::(?:get|post|put|patch|delete)\s*\(\s*\)|\bRouter::new\s*\(\s*\)`),
			reads:   eager(`\.\s*load\s*::\s*<[^>]+>\s*\(`, `::find\s*\(\s*\)\s*\.\s*all\s*\(`),
		},
	}

	// laravelFacades are Laravel's facades and support classes: their all()
	// and get() read the request, the session, the cache or a config, not a
	// table (#1350 review).
	laravelFacades = regexp.MustCompile(`^(?:App|Arr|Artisan|Auth|Blade|Broadcast|Bus|Cache|Collection|Config|Context|Cookie|Crypt|Date|DB|Event|File|Gate|Hash|Http|Input|Lang|Log|Mail|Notification|Number|Password|Process|Queue|RateLimiter|Redirect|Redis|Request|Response|Route|Schedule|Schema|Session|Storage|Str|URL|Validator|View|Vite)::`)
	// phpUseRe is a PHP use statement: the class imported, and its alias.
	phpUseRe = regexp.MustCompile(`(?m)^\s*use\s+\\?((?:\w+\\)*\w+)(?:\s+as\s+(\w+))?\s*;`)
	// limitedRe: the statement limits or pages the rows.
	limitedRe = regexp.MustCompile(`(?i)\b(?:limit|take|top|skip|offset|first|setMaxResults|setFirstResult|pag(?:e|ed|es|ing|eable|eRequest|eSize)|paginat\w*|count|exists|any)\b|\[\s*-?\d*\s*:\s*-?\w+\s*\]`)
	// sqlLimitRe: the query text itself limits the rows.
	sqlLimitRe = regexp.MustCompile(`(?i)\blimit\s+[\d:?$]|\btop\s*\(?\s*\d|\bfetch\s+(?:first|next)\b|\browNum\b`)
	// lazyKeptRe: the statement stores a lazy query in a local name, or
	// returns it to the framework (a DRF get_queryset), which may page it.
	lazyKeptRe = regexp.MustCompile(`^\s*(?:return\s+|[a-z_]\w*\s*(?::\s*[\w\[\]., ]+)?=\s*)$`)
)

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	spec := specs[lang]
	if spec == nil {
		return nil
	}
	code := string(lexctx.MaskNonCode(lang, content))
	if !spec.handler.MatchString(code) {
		return nil
	}
	// The query text is read with comments blanked and strings kept: a
	// "TODO: LIMIT 50" comment limits nothing (#1351).
	sqlText := string(maskComments(lang, content))
	var out []findings.Finding
	seen := map[int]bool{}
	for _, rd := range spec.reads {
		for _, m := range rd.re.FindAllStringIndex(code, -1) {
			if rd.notRecv != nil && rd.notRecv.MatchString(code[m[0]:m[1]]) && !importsModel(code, code[m[0]:m[1]]) {
				continue
			}
			from, to := statement(code, m[0], m[1], spec.lineStmt)
			stmt := code[from:to]
			if limitedRe.MatchString(stmt) || sqlLimitRe.MatchString(sqlText[from:to]) {
				continue
			}
			if rd.lazy && lazyKeptRe.MatchString(code[from:m[0]]) {
				continue
			}
			if rd.lazy && ivarRelationChained(code, from, m[0], to) {
				continue
			}
			if spec.bounded != nil && spec.bounded.MatchString(code[m[1]:]) {
				continue
			}
			if spec.oneRow != nil && spec.oneRow(code, m[0], m[1]) {
				continue
			}
			if pagedEarlier(code, from, m[0]) {
				continue
			}
			if spec.delegate != nil && spec.delegate.MatchString(code[from:m[0]]) {
				continue
			}
			line := lexctx.LineForOffset(content, m[0])
			if seen[line] {
				continue
			}
			seen[line] = true
			call := strings.Join(strings.Fields(code[m[0]:m[1]]), "")
			out = append(out, findings.Finding{
				RuleID:     RuleID,
				Severity:   findings.SeverityLow,
				Confidence: findings.ConfidenceMedium,
				Message: "Unbounded read in a request handler's file: " + strings.TrimPrefix(call, ".") +
					" loads every row with no limit, so the cost of a request grows with the table (CWE-400)",
				Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
				Metadata: map[string]string{"cwe": cwe, "language": lang.String()},
			})
		}
	}
	return out
}

// maxStmt bounds how far a statement is read on either side of the call.
const maxStmt = 600

// statement returns the bounds of the statement around [at, end): back to
// the previous statement or block boundary and on to the end of the
// statement. In a line language it is the line, with the lines before and
// after it that continue a method chain.
func statement(code string, at, end int, lineStmt bool) (from, to int) {
	lo := max(0, at-maxStmt)
	hi := min(len(code), end+maxStmt)
	if lineStmt {
		from = strings.LastIndexByte(code[lo:at], '\n') + lo + 1
		to = end
		for {
			nl := strings.IndexByte(code[to:hi], '\n')
			if nl < 0 {
				return from, hi
			}
			next := strings.TrimLeft(code[to+nl+1:hi], " \t")
			if !strings.HasPrefix(next, ".") {
				return from, to + nl
			}
			to += nl + 1
		}
	}
	// A brace language's statement ends at ; { or }, and in Go, Kotlin and
	// JavaScript without semicolons also at a line break, unless the line
	// goes on with a chain or an operator. Both bounds apply: the window
	// never reaches a statement before or after this one (#1350 review).
	from = strings.LastIndexAny(code[lo:at], ";{}") + lo + 1
	from = max(from, chainStart(code, lo, at))
	to = hi
	if i := strings.IndexAny(code[end:hi], ";{}"); i >= 0 {
		to = end + i
	}
	to = min(to, chainEnd(code, end, hi))
	return from, to
}

// continuesAfter: a line ending in one of these goes on on the next line.
const continuesAfter = ".([,=+-*/&|?:"

// continues reports whether a line, trimmed, leaves its statement open.
func continues(line string) bool {
	return line != "" && strings.ContainsRune(continuesAfter, rune(line[len(line)-1]))
}

// chainStep reports whether a line, trimmed, goes on with the statement
// above it: a chain step (.x, ?.x), a closing bracket, or a leading
// operator (|| x, && x, ? x : y, + x).
func chainStep(line string) bool {
	return line != "" && strings.ContainsRune(".)|&?:+", rune(line[0]))
}

// lineAround returns the bounds of the line holding pos, within [lo, hi).
func lineAround(code string, lo, hi, pos int) (start, end int) {
	start = strings.LastIndexByte(code[lo:pos], '\n') + lo + 1
	end = hi
	if nl := strings.IndexByte(code[pos:hi], '\n'); nl >= 0 {
		end = pos + nl
	}
	return start, end
}

// chainStart is the start of the first line of the statement around at. A
// line is judged whole: .getResultList() starting its line is a chain step
// even though the read begins the line. Lines blank once comments are
// masked are stepped over (#1350 review).
func chainStart(code string, lo, at int) int {
	start, end := lineAround(code, lo, len(code), at)
	for start > lo {
		this := strings.TrimSpace(code[start:end])
		prevEnd := start - 1
		prevStart, _ := lineAround(code, lo, prevEnd, prevEnd)
		for prevStart > lo && strings.TrimSpace(code[prevStart:prevEnd]) == "" {
			prevEnd = prevStart - 1
			prevStart, _ = lineAround(code, lo, prevEnd, prevEnd)
		}
		prev := strings.TrimSpace(code[prevStart:prevEnd])
		if prev == "" || (!chainStep(this) && !continues(prev)) {
			return start
		}
		start, end = prevStart, prevEnd
	}
	return start
}

// chainEnd is the end of the last line of the statement from end, stepping
// over lines blank once comments are masked.
func chainEnd(code string, end, hi int) int {
	lineStart, lineEnd := lineAround(code, 0, hi, end)
	for lineEnd < hi {
		this := strings.TrimSpace(code[lineStart:lineEnd])
		nextStart := lineEnd + 1
		_, nextEnd := lineAround(code, 0, hi, nextStart)
		for nextEnd < hi && strings.TrimSpace(code[nextStart:nextEnd]) == "" {
			nextStart = nextEnd + 1
			_, nextEnd = lineAround(code, 0, hi, nextStart)
		}
		next := strings.TrimSpace(code[nextStart:nextEnd])
		if next == "" || (!chainStep(next) && !continues(this)) {
			return lineEnd
		}
		lineStart, lineEnd = nextStart, nextEnd
	}
	return hi
}

// localRecvRe is a local receiver right before the call: q in
// q.getResultList(), not a field (this.q) or a call's result (f().q).
var localRecvRe = regexp.MustCompile(`(?:^|[^\w.)\]])\s*([a-z_]\w*)\s*$`)

// pagedEarlier reports whether an earlier statement of the block around the
// call pages its local receiver: q.setFirstResult(..); q.setMaxResults(20);
// return q.getResultList(); (#1350 review, JPA).
func pagedEarlier(code string, from, at int) bool {
	m := localRecvRe.FindStringSubmatch(code[from:at])
	if m == nil {
		return false
	}
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(m[1]) + `\s*\.\s*set(?:MaxResults|FirstResult)\s*\(`)
	return re.MatchString(code[blockStart(code, from):from])
}

// blockStart is the offset just after the { that opens the block holding
// from, or 0.
func blockStart(code string, from int) int {
	depth := 0
	for i := from - 1; i >= 0; i-- {
		switch code[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				return i + 1
			}
			depth--
		}
	}
	return 0
}

// ivarAssignRe is a Rails instance variable assigned the relation.
var ivarAssignRe = regexp.MustCompile(`^\s*(@\w+)\s*=\s*$`)

// nextDefRe is the start of the next method in a Ruby file.
var nextDefRe = regexp.MustCompile(`(?m)^\s*def\b`)

// ivarRelationChained reports whether the relation assigned to an instance
// variable is reassigned through a chain later in the same action:
// @users = User.all; @users = @users.page(params[:page]). As with a local
// name, the relation is not loaded until something reads it (#1350 review).
func ivarRelationChained(code string, from, at, to int) bool {
	m := ivarAssignRe.FindStringSubmatch(code[from:at])
	if m == nil {
		return false
	}
	rest := code[to:]
	if i := nextDefRe.FindStringIndex(rest); i != nil {
		rest = rest[:i[0]]
	}
	v := regexp.QuoteMeta(m[1])
	return regexp.MustCompile(`(?m)^\s*` + v + `\s*=\s*` + v + `\s*\.`).MatchString(rest)
}

// importsModel reports whether the class a PHP call is made on (Event in
// Event::all()) is imported from a Models namespace: Event, Log, File and
// Notification are facade names and common model names (#1350 review).
func importsModel(code, call string) bool {
	name, _, _ := strings.Cut(call, "::")
	for _, m := range phpUseRe.FindAllStringSubmatch(code, -1) {
		parts := strings.Split(m[1], `\`)
		local := parts[len(parts)-1]
		if m[2] != "" {
			local = m[2]
		}
		if local == name && slices.Contains(parts[:len(parts)-1], "Models") {
			return true
		}
	}
	return false
}

// maskComments blanks the comments of content and keeps everything else,
// string literals included, at the same offsets.
func maskComments(lang lexctx.Lang, content []byte) []byte {
	out := []byte(string(content))
	for _, r := range lexctx.Classify(lang, content) {
		if r.Kind == lexctx.KindCode || r.Kind == lexctx.KindString {
			continue
		}
		for k := r.Start; k < r.End; k++ {
			if out[k] != '\n' {
				out[k] = ' '
			}
		}
	}
	return out
}

// goFindDest is the variable a GORM Find fills: users in Find(&users).
var goFindDest = regexp.MustCompile(`&\s*(\w+)\s*\)$`)

// goOneRow reports whether a Go Find fills a variable the function declares
// as one value, not a slice: var user User, u := User{}, p := &Profile{},
// new(T). The last declaration before the read that is still in scope there
// decides: one in a closure or a block that has closed does not (#1361). A
// named type declared as a slice in the file (type Users []User) is a slice,
// and so is new([]T). A variable the function does not declare stays a read
// of every row (#1351).
func goOneRow(code string, at, end int) bool {
	m := goFindDest.FindStringSubmatch(code[at:end])
	if m == nil {
		return false
	}
	fn := strings.LastIndex(code[:at], "\nfunc ")
	if fn < 0 {
		fn = 0
	}
	body := code[fn:at]
	v := regexp.QuoteMeta(m[1])
	slice := regexp.MustCompile(`\bvar\s+` + v + `\s+\[\]|\b` + v + `\s*:?=\s*(?:(?:make|new)\s*\(\s*)?\[\]`)
	one := regexp.MustCompile(`\bvar\s+` + v + `\s+\*?([A-Za-z_][\w.]*)\s*(?:\n|;|$)|\b` + v + `\s*:?=\s*(?:&\s*)?([A-Za-z_][\w.]*)\s*\{|\b` + v + `\s*:?=\s*new\s*\(\s*\*?([A-Za-z_][\w.]*)`)
	last := func(re *regexp.Regexp) []int {
		locs := re.FindAllStringSubmatchIndex(body, -1)
		for k := len(locs) - 1; k >= 0; k-- {
			if inScope(body, locs[k][0]) {
				return locs[k]
			}
		}
		return nil
	}
	o, sl := last(one), last(slice)
	if len(o) == 0 || (len(sl) > 0 && sl[0] > o[0]) {
		return false
	}
	for g := 2; g+1 < len(o); g += 2 {
		if o[g] >= 0 {
			return !namedSlice(code, body[o[g]:o[g+1]])
		}
	}
	return true
}

// inScope reports whether a declaration at offset d of body is still in
// scope at the end of body: no block it sits in closes in between.
func inScope(body string, d int) bool {
	depth := 0
	for k := d; k < len(body); k++ {
		switch body[k] {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return true
}

// namedSlice reports whether the file declares the type named t as a slice:
// type Users []User, or the alias type Users = []User.
func namedSlice(code, t string) bool {
	if strings.Contains(t, ".") {
		return false
	}
	return regexp.MustCompile(`\btype\s+` + regexp.QuoteMeta(t) + `\s*=?\s*\[\]`).MatchString(code)
}
