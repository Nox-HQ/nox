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
	"os"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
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
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if specs[lang] == nil || strings.HasSuffix(art.Path, ".d.ts") || source.IsTestPath(art.Path) {
			continue
		}
		content, err := os.ReadFile(art.AbsPath)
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
			handler: regexp.MustCompile(`\b(?:app|router|server|fastify|api|route)\s*\.\s*(?:get|post|put|patch|delete|all|route)\s*\(|@(?:Get|Post|Put|Patch|Delete)\s*\(|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\bexport\s+(?:const|async\s+function|function)\s+(?:loader|action)\b|\(\s*req\s*(?::\s*\w+)?\s*,\s*res\b`),
			// A no-argument find is never Array.prototype.find, which needs a
			// callback: it is Mongoose, TypeORM or a driver reading everything.
			reads: eager(
				`\.\s*(?:findMany|findAll)\s*\(\s*\)`,
				`\.\s*find\s*\(\s*(?:\{\s*\})?\s*\)`,
			),
			delegate: regexp.MustCompile(`[Ss]ervice\s*$`),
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
		},
		lexctx.LangCSharp: {
			handler: regexp.MustCompile(`\[Http(?:Get|Post|Put|Patch|Delete)\b|:\s*(?:Controller|ControllerBase|PageModel)\b|\.\s*Map(?:Get|Post|Put|Patch|Delete)\s*\(`),
			reads:   eager(`\b_?\w*(?:[Cc]ontext|[Dd]b)\s*\.\s*[A-Z]\w*\s*(?:\.\s*AsNoTracking\s*\(\s*\)\s*)?\.\s*ToList(?:Async)?\s*\(\s*\)`),
		},
		lexctx.LangPHP: {
			handler: regexp.MustCompile(`\bextends\s+\w*Controller\b|\bRoute::(?:get|post|put|patch|delete|any|match)\s*\(|#\[Route\s*\(`),
			reads:   eager(`\b[A-Z]\w*::(?:all|get)\s*\(\s*\)`, `->\s*findAll\s*\(\s*\)`),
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

	// limitedRe: the statement limits or pages the rows.
	limitedRe = regexp.MustCompile(`(?i)\b(?:limit|take|top|skip|offset|first|setMaxResults|setFirstResult|pag(?:e|ed|es|ing|inate|inated|eable|eRequest|eSize)|count|exists|any)\b|\[\s*-?\d*\s*:\s*-?\w+\s*\]`)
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
	raw := string(content)
	var out []findings.Finding
	seen := map[int]bool{}
	for _, rd := range spec.reads {
		for _, m := range rd.re.FindAllStringIndex(code, -1) {
			from, to := statement(code, m[0], m[1], spec.lineStmt)
			stmt := code[from:to]
			if limitedRe.MatchString(stmt) || sqlLimitRe.MatchString(raw[from:to]) {
				continue
			}
			if rd.lazy && lazyKeptRe.MatchString(code[from:m[0]]) {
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
	from = strings.LastIndexAny(code[lo:at], ";{}") + lo + 1
	to = hi
	if i := strings.IndexAny(code[end:hi], ";{}"); i >= 0 {
		to = end + i
	}
	return from, to
}
