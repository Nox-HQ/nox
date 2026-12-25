package authz

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	nsource "github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// AUTHN-006, THE PROPOSITION.
//
//	A function writes a user's new password (hash) and does not invalidate
//	that user's other sessions or tokens. Whoever already holds a session or
//	a token -- the attacker the user is changing the password to lock out --
//	stays logged in (CWE-613, insufficient session expiration).
//
// Languages: JavaScript/TypeScript, Python (this file), and Go, C#, PHP, Ruby,
// Kotlin and Java (passwordchange_langs.go, with the idioms of each). Java and
// Kotlin are read more narrowly on purpose: measured, bare `setPassword`
// setters were about 90% noise (entity mappers and form binders, not password
// changes), and nothing separated the rest except what the passwordchange_langs
// header lists: a hash call in the same method, a persist call in the same
// method, and not account creation.
//
// THE WRITE, inside one function (the enclosing function, method or arrow
// body; in Python the def, by indentation); the JavaScript and Python forms:
//   - an attribute set to a hash (`user.passwordHash = ...`,
//     `user.password_hash = ...`, `.hashed_password = ...`), Python
//     `user.set_password(...)`, `.password = <hash call>`;
//   - a key of that name in an update document (`passwordHash: ...`,
//     shorthand `{ passwordHash }`, `"password_hash": ...`, a keyword
//     argument `hashed_password=...`) or `password: await bcrypt.hash(...)`;
//   - `UPDATE ... SET ... password_hash` in SQL;
//   - a local named like a hash (`const passwordHash = await hash(...)`) that
//     goes on, in the same function, into an update call's arguments or onto
//     a field. This is the main true-positive shape in TypeScript.
//
// AND the function persists with an update-shaped call: `.update(`,
// `.updateOne(`, `findByIdAndUpdate`, `.save(`, `.set(` (drizzle),
// `UPDATE ... SET`, `.commit(`, `.values(`.
// AND nothing in the function invalidates sessions or tokens.
//
// COUNTEREXAMPLES, not reported:
//   - the function invalidates: deletes, destroys, revokes, invalidates,
//     clears or flushes sessions or tokens (`prisma.session.deleteMany`,
//     `req.session.regenerate`, `refreshToken...delete`, `Session.objects
//     .filter(...).delete()`), bumps a version (`tokenVersion`,
//     `sessionVersion`, `authVersion`, `securityStamp`), records
//     `passwordChangedAt` / `tokensValidAfter` / `credentialsChangedAt`, a
//     `jti` rotation, or Django's `update_session_auth_hash`. A helper whose
//     name says it revokes or invalidates sessions or tokens counts too: calls
//     are not followed. Clearing a password-reset, verification or one-time
//     token does not count: it ends the reset link, not the sessions;
//   - account creation (a new account has no other sessions): register,
//     signup, createUser, `.create(`, insert, `new User(`, `User.objects
//     .create`;
//   - a local that is never written to a user record (a login that hashes the
//     attempt and looks the account up by it);
//   - destructuring that strips the hash (`const { passwordHash: _p, ...rest }
//     = user`), a projection (`select: { passwordHash: true }`), a type;
//   - seed, migration, fixture, test, spec, mock, declaration, generated and
//     minified files, and client-side code (components, `public/`,
//     `static/`).
//
// WHERE IT IS REPORTED: at the first write in the function; for a local hash
// that flows into an update, at the line of the local.

// StaleSessionRuleID is AUTHN-006.
const StaleSessionRuleID = "AUTHN-006"

const hashNames = `(?:password_?hash|hashed_?password|password_?digest|encrypted_?password)`

var (
	pwAttrRe = regexp.MustCompile(`(?i)\.\s*` + hashNames + `\s*=[^=>]`)
	// `.password = await bcrypt.hash(...)`, `.password = make_password(...)`.
	pwAttrHashCallRe = regexp.MustCompile(`(?i)\.\s*password\s*=\s*(?:await\s+)?(?:[\w$]+\.)*(?:hash\w*|bcrypt\w*|argon2\w*|scrypt\w*|make_password|generate_password_hash|get_password_hash)\s*\(`)
	pwKeyHashCallRe  = regexp.MustCompile(`(?i)["']?\bpassword["']?\s*[:=]\s*(?:await\s+)?(?:[\w$]+\.)*(?:hash\w*|bcrypt\w*|argon2\w*|scrypt\w*|make_password|generate_password_hash|get_password_hash)\s*\(`)
	setPasswordRe    = regexp.MustCompile(`\.\s*set_password\s*\(`)
	// A key or a keyword argument: `passwordHash: v`, `"password_hash": v`,
	// `hashed_password=v`. The value is checked by the caller.
	pwKeyRe = regexp.MustCompile(`(?i)(["']?)\b` + hashNames + `(["']?)\s*([:=])[^:=]`)
	// Shorthand in an object: `{ passwordHash }`, `{ a, passwordHash, b }`.
	pwShorthandRe = regexp.MustCompile(`(?i)[{,]\s*` + hashNames + `\s*[,}]`)
	// A local named like a hash.
	jsLocalRe = regexp.MustCompile(`(?i)\b(?:const|let|var)\s+([\w$]*` + hashNames + `[\w$]*)\s*(?::[^=\n]+)?=[^=>]`)
	pyLocalRe = regexp.MustCompile(`(?mi)^[ \t]*(\w*` + hashNames + `\w*)\s*(?::[^=\n]+)?=[^=]`)
	// UPDATE ... SET ... password_hash in a SQL string.
	pwSQLRe = regexp.MustCompile(`(?is)\bUPDATE\b[^;]{0,200}?\bSET\b[^;]{0,300}?\b` + hashNames + `\b`)

	// pwNotAValue are the words a "key:" is followed by in a projection or a
	// type annotation, not in a write.
	pwNotAValue = map[string]bool{"true": true, "false": true, "null": true, "undefined": true, "none": true,
		"string": true, "number": true, "boolean": true, "any": true, "unknown": true, "buffer": true, "date": true,
		"never": true, "void": true, "object": true, "uint8array": true, "bytes": true, "str": true}

	updateCallRe = regexp.MustCompile(`\.\s*(?:update|updateOne|updateMany|update_one|update_many|updateById|findByIdAndUpdate|findOneAndUpdate|find_one_and_update|save|saveAndFlush|set|commit|upsert|values|replaceOne|replace_one)\s*\(|(?:^|[^\w.$])update\s*\(`)
	updateSQLRe  = regexp.MustCompile(`(?is)\bUPDATE\b[^;]{0,200}?\bSET\b`)

	createRe = regexp.MustCompile(`(?i)\.\s*(?:create|createMany|insert|insertOne|insertMany|insert_one|insert_many|bulk_create|create_user|createUser|create_superuser|get_or_create)\s*\(` +
		`|\bnew\s+(?:User|Account|Member|Customer|Admin)\w*\s*\(` +
		`|\b(?:User|Account|Member|Customer|Admin)\s*\(\s*[a-z_]+\s*=` +
		`|(?:^|[^\w.$])insert\s*\(` +
		`|(?:register|signup|sign_up|createUser|create_user|createAccount|create_account|onboard)`)
	createSQLRe = regexp.MustCompile(`(?i)\binsert\s+into\b`)

	// Versions and timestamps a token check compares against, and Django's
	// own idiom.
	invalMarkers = `token_?version|session_?version|auth_?version|jwt_?version|security_?stamp|session_?epoch|` +
		`tokens?_?valid_?(?:after|from)|sessions?_?valid_?after|password_?changed|pass_?changed_?at|credentials?_?changed|last_?password_?change`
	invalNamesRe = regexp.MustCompile(`(?i)` + invalMarkers + `|` +
		`\bjti\b|update_session_auth_hash|invalidate_?before|log_?out_?(?:all|everywhere|other)|sign_?out_?(?:all|everywhere|other)`)
	// The same markers as a quoted key (`'passwordChangedAt' => now()`,
	// `"tokenVersion": 2`): the code view blanks the string, so the key is
	// read from the view.
	invalQuotedKeyRe = regexp.MustCompile(`(?i)["'\x60][\w.]*(?:` + invalMarkers + `)\w*["'\x60]\s*(?:=>|:)`)
	// An invalidating verb and then a session or token, or the reverse:
	// `revokeUserSessions(`, `prisma.session.deleteMany(`, `req.session.destroy(`,
	// `Token.objects.filter(user=u).delete()`.
	invalVerbNounRe = regexp.MustCompile(`(?i)\b(?:revoke|invalidate|destroy|delete|expire|clear|flush|purge|terminate|kill|blacklist|blocklist|regenerate|rotate|logout|log_out|signout|sign_out|remove|end|cycle)\w*[^;\n]{0,50}?(?:session|token|jti|refresh|device)`)
	invalNounVerbRe = regexp.MustCompile(`(?i)[\w$]*(?:session|token|jti|refresh|device)\w*[^;\n]{0,80}?\.\s*(?:revoke|invalidate|destroy|delete|del|expire|clear|flush|purge|terminate|kill|blacklist|blocklist|regenerate|rotate)`)
	invalSQLRe      = regexp.MustCompile(`(?i)\bdelete\s+from\s+\w*(?:session|token)`)
	// A token that is not a login credential.
	notALoginTokenRe = regexp.MustCompile(`(?i)reset|verif|otp|confirm|activat|magic|invit|csrf|captcha|e-?mail`)
	dbSessionRe      = regexp.MustCompile(`(?i)\b(?:db|database|orm)\s*\.\s*session\b`)

	pwSkipDirs = map[string]bool{"migrations": true, "migration": true, "migrate": true, "seeds": true, "seed": true,
		"seeders": true, "fixtures": true, "fixture": true, "mocks": true, "__mocks__": true, "stories": true}
	creationNameRe = regexp.MustCompile(`(?i)register|signup|sign_up|createuser|create_user|createaccount|create_account|onboard|seed`)
	climbCallees   = map[string]bool{"$transaction": true, "transaction": true, "then": true, "catch": true, "finally": true,
		"map": true, "foreach": true, "flatmap": true, "filter": true, "reduce": true, "each": true, "atomic": true,
		"withtransaction": true, "runintransaction": true, "run": true, "tap": true, "startsession": true}
	arrowCalleeRe = regexp.MustCompile(`([\w$]+)\s*\(\s*(?:async\s+)?(?:\([^()]*\)|[\w$]+)?\s*=>$`)
	funcCalleeRe  = regexp.MustCompile(`([\w$]+)\s*\(\s*(?:async\s+)?function\s*[\w$]*\s*\([^()]*\)$`)
	pyDefHeadRe   = regexp.MustCompile(`(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)`)
)

// skipPasswordChangePath reports paths where the rule makes no claim: seed,
// migration, fixture and mock files, declarations, minified bundles, tests,
// and browser code.
func skipPasswordChangePath(path string, lang lexctx.Lang) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.HasSuffix(p, ".d.ts") || strings.HasSuffix(p, ".d.mts") || strings.HasSuffix(p, ".d.cts") || strings.Contains(p, ".min.") {
		return true
	}
	segs := strings.Split(p, "/")
	for _, s := range segs[:len(segs)-1] {
		if pwSkipDirs[s] {
			return true
		}
	}
	base := segs[len(segs)-1]
	for _, w := range []string{"seed", "fixture", "mock", "migration"} {
		if strings.Contains(strings.TrimSuffix(base, filepath.Ext(base)), w) {
			return true
		}
	}
	return nsource.IsTestPath(path) || upload.ClientSide(path, lang)
}

type pwSpan struct {
	start, end int // the function's offsets: [start, end)
	name       string
}

// scanPasswordChange reports AUTHN-006 in one source file; Go, C#, PHP, Ruby,
// Kotlin and Java are read by scanPasswordChangeOther.
func scanPasswordChange(path string, lang lexctx.Lang, raw []byte) []findings.Finding {
	if pwOtherLang(lang) {
		return scanPasswordChangeOther(path, lang, raw)
	}
	if (lang != lexctx.LangJavaScript && lang != lexctx.LangPython) || !mayChangePassword(raw) || skipPasswordChangePath(path, lang) {
		return nil
	}
	codeB := lexctx.MaskNonCode(lang, raw)
	code := string(codeB)
	view := withoutComments(lang, raw) // strings kept: SQL and quoted keys live there
	var spans []pwSpan
	if lang == lexctx.LangPython {
		spans = pyFunctionSpans(code)
	}
	type group struct {
		span  pwSpan
		sites []int
	}
	groups := map[int]*group{}
	var order []int
	for _, at := range pwWriteCandidates(lang, code, view) {
		var sp pwSpan
		var ok bool
		if lang == lexctx.LangPython {
			sp, ok = pyInnermost(spans, code, at)
		} else {
			sp, ok = jsFunctionAt(codeB, at)
		}
		if !ok {
			continue
		}
		g := groups[sp.start]
		if g == nil {
			g = &group{span: sp}
			groups[sp.start] = g
			order = append(order, sp.start)
		}
		g.sites = append(g.sites, at)
	}
	sort.Ints(order)
	var out []findings.Finding
	for _, s := range order {
		g := groups[s]
		at := firstPasswordWrite(lang, g.span, code, view, g.sites)
		if at < 0 {
			continue
		}
		line := lexctx.LineForOffset(raw, at)
		out = append(out, findings.Finding{
			RuleID:     StaleSessionRuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    "Password changed without invalidating the user's other sessions or tokens",
			Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata:   map[string]string{"cwe": "CWE-613", "language": lang.String()},
		})
	}
	return out
}

// firstPasswordWrite returns the offset of the first write in the function if
// the function persists it, does not create an account, and invalidates
// nothing; -1 otherwise.
func firstPasswordWrite(lang lexctx.Lang, sp pwSpan, code, view string, sites []int) int {
	body, bodyView := code[sp.start:sp.end], view[sp.start:sp.end]
	if creationNameRe.MatchString(sp.name) || createRe.MatchString(body) || createSQLRe.MatchString(bodyView) {
		return -1
	}
	hasUpdate := updateCallRe.MatchString(body) || updateSQLRe.MatchString(bodyView)
	if !hasUpdate || invalidatesSessions(body, bodyView) {
		return -1
	}
	sort.Ints(sites)
	for _, at := range sites {
		if at < sp.start || at >= sp.end {
			continue
		}
		if name := localHashName(lang, code, at); name != "" {
			if !flowsToWrite(code, at, sp.end, name) {
				continue
			}
		}
		return at
	}
	return -1
}

// localHashName returns the local's name when the candidate at offset at is a
// local declaration, "" when it is a direct write.
func localHashName(lang lexctx.Lang, code string, at int) string {
	re := jsLocalRe
	if lang == lexctx.LangPython {
		re = pyLocalRe
	}
	end := strings.IndexByte(code[at:], '\n')
	if end < 0 {
		end = len(code) - at
	}
	if m := re.FindStringSubmatch(code[at : at+end]); len(m) > 1 && strings.HasPrefix(code[at:at+end], m[0]) {
		return m[1]
	}
	return ""
}

// flowsToWrite reports whether the local name, declared at decl, reaches an
// update call's arguments or is assigned to a field before the function ends:
// a local that only feeds a lookup does not.
func flowsToWrite(code string, decl, end int, name string) bool {
	rest := code[decl:end]
	nameRe := regexp.MustCompile(`\b` + srcfile.Quote(name) + `\b`)
	for _, m := range updateCallRe.FindAllStringIndex(rest, -1) {
		open := strings.IndexByte(rest[m[0]:m[1]], '(')
		if open < 0 {
			continue
		}
		if args := balanced(rest, m[0]+open); nameRe.MatchString(args) {
			return true
		}
	}
	if updateSQLRe.MatchString(rest) && nameRe.MatchString(rest) {
		// A raw UPDATE whose parameters carry the local.
		for _, m := range updateSQLRe.FindAllStringIndex(rest, -1) {
			tail := rest[m[1]:min(len(rest), m[1]+400)]
			if nameRe.MatchString(tail) {
				return true
			}
		}
	}
	return regexp.MustCompile(`\.\s*\w+\s*=\s*(?:await\s+)?` + srcfile.Quote(name) + `\b`).MatchString(rest)
}

// balanced returns the text inside the parenthesis opening at open.
func balanced(s string, open int) string {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[open+1 : i]
			}
		}
	}
	return s[open+1:]
}

// invalidatesSessions reports whether the function ends sessions or tokens,
// records that the credentials changed, or calls a helper that says it does.
func invalidatesSessions(code, view string) bool { return invalidatesSessionsIn(code, view, false) }

// invalidatesSessionsIn is invalidatesSessions; with chain set, the receiver
// the call is made on is read with the match, so `resetTokenRepository
// .delete(token)` is a reset token's deletion whichever way the argument is
// named.
func invalidatesSessionsIn(code, view string, chain bool) bool {
	c := dbSessionRe.ReplaceAllString(code, "db.conn")
	if invalNamesRe.MatchString(c) || invalSQLRe.MatchString(view) || invalQuotedKeyRe.MatchString(view) {
		return true
	}
	for _, re := range []*regexp.Regexp{invalVerbNounRe, invalNounVerbRe} {
		for _, m := range re.FindAllStringIndex(c, -1) {
			text := c[m[0]:m[1]]
			if chain {
				text = receiverChain(c, m[0]) + text
			}
			if !notALoginTokenRe.MatchString(text) {
				return true
			}
		}
	}
	return false
}

// receiverChain returns the dotted identifier path that ends right before at.
func receiverChain(s string, at int) string {
	i := at
	for i > 0 && (isIdentByte(s[i-1]) || s[i-1] == '.') {
		i--
	}
	return s[i:at]
}

func mayChangePassword(raw []byte) bool {
	s := strings.ToLower(string(raw))
	return strings.Contains(s, "set_password") ||
		(strings.Contains(s, "password") && (strings.Contains(s, "hash") || strings.Contains(s, "digest") || strings.Contains(s, "encrypted")))
}

// pwWriteCandidates returns the offsets of every place that may write a
// password hash, in either view.
func pwWriteCandidates(lang lexctx.Lang, code, view string) []int {
	var out []int
	add := func(re *regexp.Regexp, text string) {
		for _, m := range re.FindAllStringIndex(text, -1) {
			out = append(out, m[0])
		}
	}
	add(pwAttrRe, code)
	add(pwAttrHashCallRe, code)
	add(pwSQLRe, view)
	if lang == lexctx.LangPython {
		add(setPasswordRe, code)
		add(pyLocalRe, code)
	} else {
		add(jsLocalRe, code)
	}
	// Keys and keyword arguments read from the view, which keeps quoted keys.
	for _, m := range pwKeyRe.FindAllStringSubmatchIndex(view, -1) {
		if pwKeyIsWrite(view, m) {
			out = append(out, m[0])
		}
	}
	for _, m := range pwKeyHashCallRe.FindAllStringIndex(view, -1) {
		out = append(out, m[0])
	}
	for _, m := range pwShorthandRe.FindAllStringIndex(code, -1) {
		if !isDestructuring(code, m[1]-1) {
			out = append(out, m[0])
		}
	}
	return out
}

// pwKeyIsWrite checks the text after a `key:` or `key=`: a type, a boolean in
// a projection, or a destructuring rename to an unused name is not a write.
func pwKeyIsWrite(view string, m []int) bool {
	sep := view[m[6]:m[7]]
	// `hashed_password=v` at the start of a statement is a local, found
	// separately; as a keyword argument it follows `(` or `,`.
	before := strings.TrimRight(view[:m[0]], " \t\r\n")
	if sep == "=" && !strings.HasSuffix(before, "(") && !strings.HasSuffix(before, ",") {
		return false
	}
	if sep == ":" && !strings.HasSuffix(before, "{") && !strings.HasSuffix(before, ",") && !strings.HasSuffix(before, "(") {
		return false
	}
	rest := strings.TrimLeft(view[m[7]:], " \t\r\n")
	if rest == "" || rest[0] == '_' {
		return false
	}
	word := rest
	for i := 0; i < len(rest); i++ {
		if !isIdentByte(rest[i]) {
			word = rest[:i]
			break
		}
	}
	return !pwNotAValue[strings.ToLower(word)]
}

// isDestructuring reports whether the brace closing at or after pos ends a
// destructuring pattern: `const { passwordHash, ...rest } = user`.
func isDestructuring(code string, pos int) bool {
	depth := 0
	for i := pos; i < len(code); i++ {
		switch code[i] {
		case '{':
			depth++
		case '}':
			if depth == 0 || (i == pos && depth == 0) {
				rest := strings.TrimLeft(code[i+1:], " \t")
				return strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") && !strings.HasPrefix(rest, "=>")
			}
			depth--
		}
	}
	return false
}

// ---- function bounds ----

// pyFunctionSpans lists every def with the offsets of its whole body.
func pyFunctionSpans(code string) []pwSpan {
	var out []pwSpan
	for _, d := range pyDefHeadRe.FindAllStringSubmatchIndex(code, -1) {
		indent := d[3] - d[2]
		i := logicalEnd(code, d[1])
		end := len(code)
		for pos := i + 1; pos < len(code); {
			nl := strings.IndexByte(code[pos:], '\n')
			lineEnd := len(code)
			if nl >= 0 {
				lineEnd = pos + nl
			}
			line := code[pos:lineEnd]
			if strings.TrimSpace(line) != "" && leadingSpace(line) <= indent {
				end = pos
				break
			}
			pos = lineEnd + 1
		}
		out = append(out, pwSpan{start: d[0], end: end, name: code[d[4]:d[5]]})
	}
	return out
}

// pyInnermost returns the innermost def containing at.
func pyInnermost(spans []pwSpan, code string, at int) (pwSpan, bool) {
	best, found := pwSpan{}, false
	for _, s := range spans {
		if s.start <= at && at < s.end && (!found || s.start > best.start) {
			best, found = s, true
		}
	}
	return best, found
}

// jsFunctionAt walks out through the blocks around at to the first function
// body and returns its offsets. An anonymous callback handed to a transaction,
// `then`, `map` and the like is walked through: the function is the one that
// called it. A route callback is a function of its own.
func jsFunctionAt(code []byte, at int) (pwSpan, bool) {
	pos := at
	for pos > 0 {
		open := openingBrace(code, pos)
		if open < 0 {
			return pwSpan{}, false
		}
		before := strings.TrimRight(string(code[max(0, open-400):open]), " \t\r\n")
		name, isFn, climb := classifyJSBlock(before)
		if isFn && !climb {
			end := matchingBrace(code, open)
			if end < 0 {
				return pwSpan{}, false
			}
			return pwSpan{start: open, end: end + 1, name: name}, true
		}
		pos = open
	}
	return pwSpan{}, false
}

func classifyJSBlock(before string) (name string, isFn, climb bool) {
	switch {
	case strings.HasSuffix(before, "=>"):
		if m := arrowNameRe.FindStringSubmatch(before); m != nil {
			return m[1], true, false
		}
		if m := arrowCalleeRe.FindStringSubmatch(before); len(m) > 1 && climbCallees[strings.ToLower(m[1])] {
			return "", true, true
		}
		return "", true, false
	case javaMethodRe.MatchString(before):
		nm := nameBeforeParams(before)
		switch {
		case nm == "":
			return "", false, false
		case nm == "function":
			if m := funcCalleeRe.FindStringSubmatch(before); len(m) > 1 && climbCallees[strings.ToLower(m[1])] {
				return "", true, true
			}
			return "", true, false
		case blockWords[nm]:
			return "", false, false
		}
		return nm, true, false
	}
	return "", false, false
}

// matchingBrace returns the offset of the '}' closing the '{' at open, or -1.
func matchingBrace(code []byte, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch code[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
