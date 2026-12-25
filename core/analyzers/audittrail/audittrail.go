// Package audittrail reports a privileged or destructive change that leaves no
// audit record, in a codebase that keeps an audit trail (CWE-778).
//
// THE PROPOSITION. AUDIT-001 claims three things about one function -- a route
// handler, a controller action, a service method:
//
//  1. it deletes a record through the data layer (repo.delete, prisma.x.delete,
//     db.delete(table), em.remove, user.destroy, $user->delete(), _db.Users.Remove,
//     gorm db.Delete), or changes who may do what on an account-like entity: its
//     role, status, active/enabled/disabled/suspended/locked flag, permissions or
//     owner (user.setRole(r), user.role = r, repo.update(id, {isActive: false}),
//     db.update(users).set({role}), user.update!(role:), $user->update(['role' => ...]));
//  2. the same function makes no audit call; and
//  3. the same file does audit: another function in it makes an audit call
//     (auditLog.create, auditService.record, createAuditEntry,
//     AuditLog.objects.create, _db.AuditLogs.Add, INSERT INTO audit_log ...).
//
// Without (3) "no audit entry" is a statement about the project's logging
// design, not about this function, and is not made. With it, this function is
// the privileged change its own file's audit trail does not see: who deleted,
// disabled or promoted whom cannot be reconstructed afterwards. (A
// codebase-wide gate was measured first: the same recall at a third of the
// precision -- an offer-usage "audit" in one service is not a security trail
// in the next.)
//
// WHAT IS NOT REPORTED. A call into a service method (adminService.setEnabled(id,
// on)) that may audit inside; housekeeping deletes of sessions, tokens, caches and
// one-time codes; a login timestamp; a change in the audit module, a DAO, a
// repository, a filter or an interceptor; a file that is not a handler, controller,
// route, action or service.
package audittrail

import (
	"context"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is AUDIT-001.
const RuleID = "AUDIT-001"

// Analyzer reports privileged changes missing from the audit trail.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Privileged or destructive change with no audit record: a handler or service deletes a record, or changes an account's role, status, " +
			"enabled/active flag, permissions or owner, without the audit call the rest of the codebase makes for such changes (CWE-778)",
		Severity: findings.SeverityLow,
		// Medium: the change and the missing call are read from the function;
		// an audit written by a database trigger or an ORM hook is not seen.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"logging", "audit-trail", "repudiation", "cwe-778", "owasp-a09"},
		Remediation: "Record the change in the audit trail the codebase already keeps: who acted, on which record, what changed (before and after), when, and from where. " +
			"Write the entry in the same transaction as the change, so that neither can exist without the other.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/778.html",
			"https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
			"https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-778"},
	})
	return rs
}

// ScanArtifacts reports privileged changes without an audit call, in
// handler and service files that audit elsewhere.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if specFor(lang) == nil || strings.HasSuffix(art.Path, ".d.ts") || source.IsTestPath(art.Path) ||
			!roleFile.MatchString(art.Path) || notBusiness.MatchString(baseName(art.Path)) {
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

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// roleFile is a file that handles requests or carries business operations.
var roleFile = regexp.MustCompile(`(?i)(service|controller|route|router|api|action|handler|resource|endpoint|view|admin|bean)[^/\\]*\.\w+$|(?:^|[/\\])(routes|controllers|api|actions|handlers|services|views)[/\\]`)

// notBusiness is the audit module itself and the data layer under the services.
var notBusiness = regexp.MustCompile(`(?i)audit|dao|repositor|persistence|filter|interceptor|migration|seed`)

// mayAudit is a cheap prefilter for CountAuditCalls.
var mayAudit = regexp.MustCompile(`(?i)audit`)

// CountAuditCalls counts the audit calls in one file.
func CountAuditCalls(lang lexctx.Lang, content []byte) int {
	code := string(lexctx.MaskNonCode(lang, content))
	n := 0
	for _, m := range auditCall.FindAllStringIndex(code, -1) {
		if !strings.Contains(strings.ToLower(code[m[0]:m[1]]), "auditable") {
			n++
		}
	}
	return n + len(auditSQL.FindAllIndex(content, -1))
}

// auditCall is a call that writes an audit record: audit(...), auditLog(...),
// x.audit.record(...), auditService.log(...), createAuditEntry(...),
// AuditLog.objects.create(...), _db.AuditLogs.Add(...), new AuditEvent(...).
var auditCall = regexp.MustCompile(`(?i)\b_?audit(?:log|trail|event|entry)?\s*\(|` +
	`\b_?\w*audit\w*\s*(?:\(\s*\))?\s*(?:\.\s*objects)?\s*(?:\.|->|::)\s*(?:create|insert|save|log|record|write|emit|push|add|append|track|info)\w*\s*\(|` +
	`\b(?:record|log|write|emit|create|append|add|save|track)_?audit\w*\s*\(|` +
	`\bnew\s+audit(?:log|event|entry|record)\w*\s*\(|` +
	`\(\s*\w*audit\w*\s*\)\s*\.\s*(?:save|insert|create|add)\w*\s*\(`)

// auditSQL is an INSERT into an audit table written as SQL.
var auditSQL = regexp.MustCompile(`(?i)\binsert\s+into\s+["'\x60]?audit`)

// unitHasAudit reports whether a function makes an audit call.
func unitHasAudit(code, raw string) bool {
	for _, m := range auditCall.FindAllStringIndex(code, -1) {
		if !strings.Contains(strings.ToLower(code[m[0]:m[1]]), "auditable") {
			return true
		}
	}
	return auditSQL.MatchString(raw)
}

// ScanFile returns the findings in one file: none unless the file itself
// makes an audit call.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	spec := specFor(lang)
	if spec == nil || !mayAudit.Match(content) || CountAuditCalls(lang, content) == 0 {
		return nil
	}
	raw := string(content)
	code := string(lexctx.MaskNonCode(lang, content))
	var out []findings.Finding
	for _, u := range units(spec, code) {
		seg, rawSeg := code[u[0]:u[1]], raw[u[0]:u[1]]
		at, what := mutation(spec, seg, rawSeg)
		if at < 0 || unitHasAudit(seg, rawSeg) {
			continue
		}
		line := lexctx.LineForOffset(content, u[0]+at)
		out = append(out, findings.Finding{
			RuleID:     RuleID,
			Severity:   findings.SeverityLow,
			Confidence: findings.ConfidenceMedium,
			Message: "Privileged change with no audit record: this function " + what + " but makes none of the audit calls the rest of the codebase makes, " +
				"so who did it and to which record cannot be reconstructed (CWE-778)",
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: map[string]string{"cwe": "CWE-778", "language": lang.String()},
		})
	}
	return out
}

// units splits the file at function starts; each unit runs to the next start.
func units(spec *langSpec, code string) [][2]int {
	var starts []int
	for _, m := range spec.fn.FindAllStringSubmatchIndex(code, -1) {
		if len(m) >= 4 && m[2] >= 0 && notAFunction[code[m[2]:m[3]]] {
			continue
		}
		starts = append(starts, m[0])
	}
	out := make([][2]int, 0, len(starts))
	for i, s := range starts {
		end := len(code)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		out = append(out, [2]int{s, end})
	}
	return out
}

// notAFunction are keywords a "name(...) {" start pattern also matches.
var notAFunction = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
	"function": true, "foreach": true, "using": true, "lock": true, "else": true, "do": true,
}

// mutation returns the offset of the first privileged or destructive change in
// the function and a description, or -1.
func mutation(spec *langSpec, seg, raw string) (at int, what string) {
	for _, m := range spec.del.FindAllStringIndex(seg, -1) {
		recv := receiver(seg, m[0])
		args := callArgs(seg, raw, m[1])
		if housekeeping.MatchString(args) || housekeeping.MatchString(lastSegment(recv)) && !sqlaSession.MatchString(recv) {
			continue
		}
		if dataRecv.MatchString(recv) || spec.entityDelete && account.MatchString(lastSegment(recv)) {
			return m[0], "deletes a record"
		}
	}
	if creating.MatchString(unitName(seg)) {
		return -1, "" // registration, import, provisioning: a record is made, not changed
	}
	for _, m := range spec.setter.FindAllStringIndex(seg, -1) {
		recv := lastSegment(receiver(seg, m[0]))
		args := callArgs(seg, seg, m[1])
		if serviceRecv.MatchString(recv) {
			continue // userService.setRole(r): the service may audit inside
		}
		if !account.MatchString(recv) && !accountType.MatchString(firstN(args, 40)) {
			continue // u.setStatus(UserStatus.DISABLED) names the account in its argument
		}
		if topLevelComma(args) {
			continue // setEnabled(id, on): a service method that may audit inside
		}
		return m[0], "changes an account's role, status or access"
	}
	for _, m := range propAssign.FindAllStringSubmatchIndex(seg, -1) {
		recv := seg[m[2]:m[3]]
		if !account.MatchString(strings.TrimPrefix(recv, "$")) {
			continue
		}
		return m[0], "changes an account's " + strings.ToLower(seg[m[4]:m[5]])
	}
	for _, m := range spec.update.FindAllStringIndex(seg, -1) {
		recv := receiver(seg, m[0])
		if last := strings.ToLower(lastSegment(recv)); notARecord[last] || recv == "" {
			continue // this.update(...) is the service's own method; ctx.update({...}) is a dict
		}
		args := callArgs(seg, raw, m[1])
		first := firstArg(args)
		if lit, ok := leadingString(first); ok && !privColumn.MatchString(lit) {
			continue // router.patch('/path', ...), jdbc.update("insert ...")
		}
		if strings.HasPrefix(strings.TrimSpace(seg[m[0]:m[1]]), ".save") && createLiteral(args) {
			continue // repo.save({ ...dto }): a new record
		}
		end := min(len(seg), m[1]-1+len(args)) // args starts at the call's "("
		if chained := chainedSet.FindStringIndex(seg[end:]); args != "" && chained != nil {
			// drizzle: db.update(users).set({ role }) -- the fields are in .set(...)
			args += callArgs(seg, raw, end+chained[1])
		}
		target := recv
		if t := strings.TrimSpace(first); !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
			target += " " + t // db.update(users): the table is the first argument
		}
		if privKey.MatchString(args) && account.MatchString(target) && !notPrivileged.MatchString(args) {
			return m[0], "changes an account's role, status or access"
		}
	}
	return -1, ""
}

// unitName is the function's name: the identifier before its first "(".
func unitName(seg string) string {
	head := seg
	if i := strings.IndexByte(seg, '('); i >= 0 {
		head = seg[:i]
	}
	if m := lastIdent.FindStringSubmatch(head); m != nil {
		return m[1]
	}
	return ""
}

// leadingString returns the body of a string literal that opens the text.
func leadingString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || !strings.ContainsRune("\"'`", rune(s[0])) {
		return "", false
	}
	if end := strings.IndexByte(s[1:], s[0]); end >= 0 {
		return s[1 : 1+end], true
	}
	return s[1:], true
}

// firstArg is the first top-level argument of a call's argument text.
func firstArg(args string) string {
	depth := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
			if depth == 0 {
				return args[1:i]
			}
		case ',':
			if depth == 1 {
				return args[1:i]
			}
		}
	}
	return strings.TrimPrefix(args, "(")
}

// createLiteral: save({...}) of an object literal with no id is an insert.
func createLiteral(args string) bool {
	a := strings.TrimSpace(strings.TrimPrefix(args, "("))
	return strings.HasPrefix(a, "{") && !hasID.MatchString(a)
}

func firstN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// receiver returns the expression the call at i is made on: repo.users in
// repo.users.delete(, $user in $user->delete(.
func receiver(s string, i int) string {
	j := i
	for j > 0 && i-j <= 160 {
		c := s[j-1]
		switch {
		case c == ')' || c == ']':
			// skip a balanced call or index: filter(x=1), Users[0]
			open, depth := byte('('), 0
			if c == ']' {
				open = '['
			}
			k := j - 1
			for ; k >= 0 && i-k <= 160; k-- {
				if s[k] == c {
					depth++
				} else if s[k] == open {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			if k < 0 || depth != 0 {
				return s[j:i]
			}
			j = k
		case isIdent(c) || c == '.' || c == '$' || c == ':' || c == '?' || c == '!':
			j--
		case c == '>' && j > 1 && s[j-2] == '-':
			j -= 2
		case (c == ' ' || c == '\t' || c == '\n' || c == '\r') && j < len(s) && s[j] == '.':
			for j > 0 && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '\n' || s[j-1] == '\r') {
				j-- // a chain continued on the next line: db\n  .delete(users)
			}
		default:
			return stripSpace(s[j:i])
		}
	}
	return stripSpace(s[j:i])
}

func stripSpace(s string) string {
	return strings.Join(strings.Fields(s), "")
}

func lastSegment(recv string) string {
	recv = strings.TrimRight(recv, "().-> :")
	if k := strings.LastIndexAny(recv, ".>:"); k >= 0 {
		recv = recv[k+1:]
	}
	return strings.TrimPrefix(recv, "$")
}

func isIdent(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// callArgs returns the argument text of the call whose name ends at i (raw
// text, so string keys such as 'role' => stay readable). A call without
// parentheses (Ruby user.destroy) has none.
func callArgs(code, raw string, i int) string {
	j := i
	for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
		j++
	}
	if j > 0 && code[j-1] == '(' {
		j--
	}
	if j >= len(code) || code[j] != '(' {
		return ""
	}
	depth := 0
	for k := j; k < len(code) && k < j+1500; k++ {
		switch code[k] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
			if depth == 0 {
				return raw[j : k+1]
			}
		}
	}
	return raw[j:min(len(raw), j+400)]
}

// topLevelComma reports whether a call has more than one argument.
func topLevelComma(args string) bool {
	depth := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		case ',':
			if depth == 1 {
				return true
			}
		}
	}
	return false
}

var (
	// account is an entity whose role, status or existence decides access.
	account = regexp.MustCompile(`(?i)user|account|member|staff|employee|api_?key|beneficiar|vendor|org|tenant|enrol|partner|webhook|worker|agent|role|permission|admin|customer|seller|instructor|student|patient|provider|contact|client`)
	// dataRecv is a data-layer receiver: repo.delete, prisma.user.delete, em.remove, _db.Users.Remove.
	dataRecv    = regexp.MustCompile(`(?i)(?:^|[.$>(\s])(?:_?\w*repo\w*|\w*repository|prisma|db|_db|em|entitymanager|manager|\w*dao|knex\w*|tx|trx|_?context|dbcontext|objects|session)(?:[.)\-\]>]|$)`)
	accountType = regexp.MustCompile(`(?i)(?:user|account|member|staff|employee|customer|admin)\w*(?:status|role|state)\b|\bRoles?\.`)
	creating    = regexp.MustCompile(`(?i)^(?:create|register|signup|sign_up|import|seed|bootstrap|provision|invite|add|new|onboard)|import|csv|seed`)
	lastIdent   = regexp.MustCompile(`(\w+)\s*$`)
	privColumn  = regexp.MustCompile(`(?i)^(?:role|roles|status|is_?active|active|is_?disabled|disabled|suspended|locked|is_?admin|permissions)$`)
	hasID       = regexp.MustCompile(`\bid\s*[:,}]|\.{3}\s*\w+`)
	notARecord  = map[string]bool{"this": true, "self": true, "ctx": true, "context": true, "data": true, "params": true, "state": true, "form": true,
		"headers": true, "options": true, "opts": true, "config": true, "body": true, "payload": true, "kwargs": true, "defaults": true, "attrs": true,
		"router": true, "app": true, "server": true, "fastify": true, "jdbc": true, "jdbctemplate": true, "hash": true, "hmac": true, "digest": true, "md": true}
	chainedSet   = regexp.MustCompile(`^\s*\.\s*set\s*\(`)
	sqlaSession  = regexp.MustCompile(`\bdb\s*\.\s*session\b`)
	housekeeping = regexp.MustCompile(`(?i)token|session|cache|otp\b|nonce|verification|refresh|\block\b|tmp|temp|draft|notification|cart`)
	serviceRecv  = regexp.MustCompile(`(?i)(service|manager|facade|controller|client|admin|gateway|api|repository|repo)$`)
	// privKey is a field that decides access, as a key in an update's arguments.
	privKey       = regexp.MustCompile(`(?i)["':]?\b(?:role|roles|status|is_?active|active|is_?disabled|disabled|suspended|is_?suspended|locked|is_?locked|permissions|is_?admin|is_?staff|is_?superuser|credit_?hold|waived\w*)\b["']?\s*(?::|=>|=[^=]|,)`)
	notPrivileged = regexp.MustCompile(`(?i)last_?login|login_?at|last_?seen|failed_?attempts|refresh_?token`)
	// propAssign is user.role = x, $user->isActive = false, user.IsActive = false.
	propAssign = regexp.MustCompile(`(?i)(\$?\b\w+)\s*(?:\.|->)\s*(role|roles|status|is_?active|active|is_?enabled|enabled|is_?disabled|disabled|is_?suspended|suspended|is_?locked|locked|permissions|is_?admin|is_?staff|is_?superuser)\s*=[^=>]`)
)
