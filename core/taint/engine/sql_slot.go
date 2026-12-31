package engine

import (
	"go/ast"
	"go/token"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/taint"
)

// What a query binds is not in its text, so only the argument that holds the text
// can carry an injection (#1503). Which one that is depends on the library: for
// database/sql it is the first of db.Query, for pgx and clickhouse-go the one after
// the context, and a wrapper may take its client first. The name of the call does
// not tell them apart; what stands in the first argument does.

// sqlCalls are, by language, the calls that take SQL text and then what it binds.
// True for those of database/sql that always take a context first. By language,
// since other languages have calls of the same name with other arguments.
var sqlCalls = map[string]map[string]bool{
	"go": {
		"db.Query": false, "db.QueryRow": false, "db.Exec": false, "db.Prepare": false,
		"db.QueryContext": true, "db.QueryRowContext": true, "db.ExecContext": true, "db.PrepareContext": true,
	},
	"javascript": {
		"$executeRawUnsafe": false, "$queryRawUnsafe": false, "AppDataSource.query": false,
		"connection.execute": false, "connection.query": false, "dataSource.query": false, "db.all": false,
		"db.any": false, "db.each": false, "db.execute": false, "db.get": false, "db.many": false,
		"db.manyOrNone": false, "db.none": false, "db.one": false, "db.oneOrNone": false, "db.query": false,
		"db.result": false, "db.run": false, "entityManager.query": false, "knex.raw": false,
		"manager.query": false, "pool.execute": false, "pool.query": false, "queryRunner.query": false,
		"sequelize.query": false,
	},
}

// sqlTextSlots returns the arguments of a call that may hold its SQL text, or nil
// for a call that is none of sqlCalls or doesn't show them: `db.QueryContext(q...)`.
// Where the first argument is neither clearly the text nor clearly a context, both
// of the first two count: a false alarm is better than a miss.
func sqlTextSlots(lang, call string, info taint.SinkArgInfo) []int {
	afterContext, ok := sqlCalls[lang][call]
	n := len(info.PositionalVars)
	switch {
	case !ok || n == 0:
		return nil
	case afterContext || info.FirstArg == taint.FirstArgContext:
		if n < 2 {
			return nil
		}
		return []int{1}
	case info.FirstArg == taint.FirstArgSQL || n < 2:
		return []int{0}
	}
	return []int{0, 1}
}

const (
	quoteStart = "[\"'`]"
	// sqlStart is how the text of a statement begins.
	sqlStart = quoteStart + `\s*(?i:select|insert|update|delete|with|call|exec|execute|merge|replace|create|alter|drop|truncate|explain|pragma|show|values)\s`
)

var (
	sqlLiteralRe = regexp.MustCompile(`^` + sqlStart)
	// sqlNameRe: a name given SQL text, in Go or JavaScript.
	sqlNameRe = regexp.MustCompile(`([A-Za-z_$][\w$]*)(?:\s*:\s*string|\s+string)?\s*:?=\s*(?:fmt\.Sprintf\(\s*)?` + sqlStart)
	// declaredRe: a name declared, whatever it is given.
	declaredRe = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)|([A-Za-z_]\w*)\s*:=`)
	// sqlPropertyRe: an options object that holds the text itself.
	sqlPropertyRe = regexp.MustCompile(`[{,]\s*(?:text|sql)\s*[:,}]`)
	contextNameRe = regexp.MustCompile(`(?:^|\.)(?:ctx|\w*Ctx|context)$|^context\.\w+$|\.Context$`)
)

// sqlNames are the names of a file that hold SQL text wherever they are declared.
func sqlNames(content []byte) map[string]bool {
	count := map[string]int{}
	for _, m := range sqlNameRe.FindAllSubmatchIndex(content, -1) {
		name := string(content[m[2]:m[3]])
		if declaredRe.Match(content[lineStart(content, m[2]):m[1]]) {
			count[name]++
		} else if _, ok := count[name]; !ok {
			count[name] = 0 // in a `const ( … )` block, or given a value later
		}
	}
	for _, m := range declaredRe.FindAllSubmatch(content, -1) {
		name := string(m[1]) + string(m[2])
		if _, ok := count[name]; ok {
			count[name]--
		}
	}
	names := map[string]bool{}
	for name, n := range count {
		names[name] = n >= 0
	}
	return names
}

func lineStart(content []byte, at int) int {
	for at > 0 && content[at-1] != '\n' {
		at--
	}
	return at
}

// applyFirstArg records what the first argument of each call of sqlCalls is.
func applyFirstArg(drafts []unitDraft, lang lexctx.Lang, content []byte) {
	calls := sqlCalls[lang.String()]
	if calls == nil {
		return
	}
	methods := map[string]bool{}
	for c := range calls {
		methods[lastSegment(c, ".")] = true
	}
	var names map[string]bool
	for i := range drafts {
		for j := range drafts[i].stmts {
			args := drafts[i].stmts[j].sinkArgs
			for call, info := range args {
				if !methods[lastSegment(call, ".")] {
					continue
				}
				if names == nil {
					names = sqlNames(content)
				}
				info.each(func(d *sinkArgDraft) { d.first = firstArg(*d, names) })
				args[call] = info
			}
		}
	}
}

func firstArg(info sinkArgDraft, names map[string]bool) taint.FirstArg {
	lead := info.lead
	if lead == "" {
		code, raw, ok := firstArgViews(info.argsCode, info.argsRaw)
		if !ok {
			return taint.FirstArgUnknown
		}
		lead = strings.TrimSpace(raw)
		if strings.HasPrefix(lead, "{") && sqlPropertyRe.MatchString(code) {
			return taint.FirstArgSQL
		}
	}
	literal := strings.IndexByte("\"'`", (lead + " ")[0]) >= 0
	switch {
	case literal && len(info.positionalVars) > 0 && len(info.positionalVars[0]) == 0,
		sqlLiteralRe.MatchString(lead), names[lead]:
		return taint.FirstArgSQL
	case contextNameRe.MatchString(lead):
		return taint.FirstArgContext
	}
	return taint.FirstArgUnknown
}

// goLead returns what a Go argument begins with: its literal, or the chain of names.
// The format of fmt.Sprintf is what its result begins with.
func goLead(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.BinaryExpr:
			e = x.X
		case *ast.CallExpr:
			chain := renderCallChain(x.Fun)
			if chain != "fmt.Sprintf" || len(x.Args) == 0 {
				return chain
			}
			if lit, ok := x.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				return lit.Value
			}
			return chain
		case *ast.BasicLit:
			return x.Value
		default:
			return renderCallChain(e)
		}
	}
}
