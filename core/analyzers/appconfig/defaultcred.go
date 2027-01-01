package appconfig

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/source"
)

// RuleDefaultCredential (APPCFG-011) reports a credential set to a well-known
// default or dictionary password in source or deployment configuration
// (CWE-798): `password = "admin"`, `DEFAULT_PASSWORD = "123456"`,
// `spring.datasource.password=root`, `POSTGRES_PASSWORD: password`,
// `def add_admin(password='admin')`, `os.getenv("DB_PASSWORD", "postgres")`.
// Whoever knows the common defaults can log in; the value does not need to be
// secret to be wrong.
//
// The claim is deliberately not the secrets analyzer's. That analyzer asks
// "was a real secret leaked?", so it treats "password", "admin" and
// "changeme" as placeholders. This rule asks "can anyone who knows the usual
// defaults log in?", for which those values are exactly the evidence.
//
// It fires when a credential-named key, variable, field or parameter
// (password, passwd, pwd, passcode, or a name ending in pass: DB_PASS,
// defPass) is
//
//   - assigned a literal that is a dictionary password (the whole value,
//     case-insensitive), or one that equals a username literal on the same or an
//     adjacent line (`user = "bob"` / `password = "bob"`); this includes a
//     parameter default, a keyword argument, and the fallback of an
//     environment lookup (os.getenv("X", "postgres"), process.env.X || 'admin',
//     ${X:-secret} in shell), which is what runs wherever the variable is
//     unset;
//   - compared with a literal of three or more characters
//     (`password == 'dsvpwa'`, `"admin".equals(password)`): a hardcoded
//     credential check, whatever the literal is.
//
// Not reported, each with a test:
//
//   - a value that is a reference rather than a literal: ${DB_PASSWORD},
//     {{ .Values.pw }}, %(pw)s, os.getenv(...), process.env.X, a placeholder
//     such as <password>, an empty string; none is in the dictionary;
//   - a name that holds something ABOUT a password, not the password
//     (password_label, passwordField, password_policy, passwordMinLength,
//     password_hash, forgot_password_url, ...), and a value that is the
//     key's own capitalised label (`password=Password`);
//   - a name that says it is an example (examplePassword, sample_password,
//     dummy_pass, fake_password, test_password), and a file whose leading
//     comment says it is placeholder, dummy or example configuration: the
//     file documents the variables, it does not deploy them;
//   - message bundles and locale directories (messages*.properties, i18n/,
//     locales/), where "password" is the word on a form;
//   - test, spec, fixture, mock, example, sample and template files and
//     directories, documentation, generated or minified files, and
//     dependency trees: their credentials are not the ones the deployment
//     runs with;
//   - in Go, "pass" in a parenthesised const block that is a list of results
//     (OutcomePass = "pass" beside OutcomeSkip = "skip"; see
//     resultListLines);
//   - a comparison with empty/None/null or with another identifier
//     (password == confirm_password);
//   - a credential-named key whose literal is not in the dictionary
//     (`password = "x8#Kq..."`): that is a leaked secret, the secrets
//     analyzer's claim, not a default.
//
// The literal is never put in the finding.
const RuleDefaultCredential = "APPCFG-011"

var defaultCredRules = []rule{{
	id: RuleDefaultCredential, cwe: "CWE-798", severity: findings.SeverityHigh,
	confidence:  findings.ConfidenceMedium,
	message:     "Credential is a well-known default or dictionary password",
	description: "A password, passwd, pwd, passcode or *_pass setting, variable, field or parameter is assigned or defaulted to a well-known default or dictionary password (admin, 123456, password, root, changeme, ...) in source, .properties, YAML, .env, shell, Dockerfile or Terraform, including as the fallback of an environment lookup, or is compared with a hardcoded literal",
	remediation: "Remove the default so startup fails when no credential is configured; read it from a secret store or the environment, generate a random one at install time, or force a change on first login. Rotate any account that was ever deployed with the committed value.",
	tags:        []string{"secrets", "default-credentials", "configuration", "owasp-a07"},
}}

// defaultPasswords are the dictionary values, lower-case; a value matches as a
// whole, case-insensitively.
var defaultPasswords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`123456 1234567 12345678 123456789 1234567890 12345 1234 111111 000000 654321 123123
		admin admin123 admin1234 administrator password password1 password123 passw0rd p@ssw0rd p@ssword root toor
		changeme change_me changeit secret qwerty letmein welcome guest test test123 default pass pass123 postgres mysql
		oracle sa manager tomcat abc123 demo user user123`) {
		m[w] = true
	}
	return m
}()

// aboutAnywhere are words that, anywhere in a credential-looking name, make it
// a name ABOUT a password (its policy, its hash, its reset flow).
var aboutAnywhere = map[string]bool{
	"forgot": true, "reset": true, "min": true, "max": true, "policy": true, "length": true, "len": true,
	"regex": true, "pattern": true, "encoder": true, "strength": true, "complexity": true, "validator": true,
	"validators": true, "validation": true, "attempts": true, "retry": true, "retries": true, "lockout": true,
	"hash": true, "hashed": true, "salt": true, "iterations": true, "algorithm": true, "rounds": true,
	"passwordless": true, "expiry": true, "expiration": true, "expires": true, "expired": true, "expire": true,
}

// aboutLast are words that, as the last word of the name, make it a name about
// a password: a label, a field or parameter name, a url, a message key.
var aboutLast = map[string]bool{
	"label": true, "hint": true, "placeholder": true, "field": true, "url": true, "uri": true, "path": true,
	"file": true, "title": true, "message": true, "msg": true, "text": true, "prompt": true, "key": true,
	"param": true, "params": true, "attr": true, "attribute": true, "name": true, "header": true, "id": true,
	"env": true, "var": true, "type": true, "input": true, "form": true, "button": true, "btn": true,
	"selector": true, "column": true, "col": true, "prefix": true, "suffix": true, "error": true, "errors": true,
	"required": true, "enabled": true, "visible": true, "show": true, "display": true, "mode": true,
	"page": true, "route": true, "view": true, "class": true, "css": true, "icon": true, "tooltip": true,
	"description": true, "desc": true, "format": true, "rule": true, "rules": true, "size": true, "count": true,
	"cost": true, "ttl": true, "timeout": true, "days": true, "seconds": true, "version": true, "provider": true,
	"manager": true, "service": true, "repository": true, "repo": true, "store": true, "storage": true,
	"factory": true, "checker": true, "dao": true, "change": true, "changed": true, "age": true,
}

// exampleWords, as any word of a name, mark a credential written as an
// example, a stand-in or test data.
var exampleWords = map[string]bool{"example": true, "sample": true, "dummy": true, "fake": true, "mock": true, "test": true, "placeholder": true, "demo": true}

var userWords = map[string]bool{"user": true, "username": true, "usr": true, "login": true, "uname": true, "account": true}

// nameWords splits an identifier or key into lower-case words at separators and
// camel-case boundaries: DBPassword -> db, password; defPwd -> def, pwd.
func nameWords(name string) []string {
	name = strings.TrimSuffix(name, "()")
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	rs := []rune(name)
	for i, r := range rs {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(cur) > 0 {
			prev := rs[i-1]
			nextLower := i+1 < len(rs) && unicode.IsLower(rs[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

// isCredentialName reports a name that holds a password: it contains
// password, passwd, pwd or passcode, or its last word is "pass"; and it is not
// a name about a password.
func isCredentialName(name string) bool {
	words := nameWords(name)
	if len(words) == 0 {
		return false
	}
	joined := strings.Join(words, "")
	cred := strings.Contains(joined, "password") || strings.Contains(joined, "passwd") ||
		strings.Contains(joined, "pwd") || strings.Contains(joined, "passcode") || words[len(words)-1] == "pass"
	if !cred {
		return false
	}
	for _, w := range words {
		if exampleWords[w] || aboutAnywhere[w] || strings.HasPrefix(w, "expir") {
			return false
		}
	}
	return !aboutLast[words[len(words)-1]]
}

func isUserName(name string) bool {
	w := nameWords(name)
	return len(w) > 0 && userWords[w[len(w)-1]]
}

// isLabelValue reports a value that is the key's own capitalised last segment
// (password=Password, "password": "Password"): the word on a form.
func isLabelValue(name, val string) bool {
	title := func(s string) string {
		if s == "" {
			return s
		}
		return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
	}
	seg := strings.ToLower(name[strings.LastIndex(name, ".")+1:])
	if val == title(seg) {
		return true
	}
	w := nameWords(name)
	return len(w) > 0 && val == title(w[len(w)-1])
}

type credKind int

const (
	credNone credKind = iota
	credCode
	credConfig
)

var (
	credCodeExt   = map[string]bool{".rb": true, ".php": true, ".cs": true, ".kts": true, ".scala": true, ".groovy": true}
	credConfigExt = map[string]bool{".properties": true, ".yml": true, ".yaml": true, ".env": true, ".tf": true, ".tfvars": true,
		".toml": true, ".ini": true, ".cfg": true, ".conf": true, ".sh": true, ".bash": true, ".zsh": true}
	skipDirs = map[string]bool{"test": true, "tests": true, "__tests__": true, "e2e": true, "spec": true, "specs": true,
		"testing": true, "testdata": true, "fixture": true, "fixtures": true, "mock": true, "mocks": true, "__mocks__": true,
		"example": true, "examples": true, "sample": true, "samples": true, "template": true, "templates": true,
		"doc": true, "docs": true, "i18n": true, "l10n": true, "locale": true, "locales": true, "translations": true,
		"node_modules": true, "vendor": true, "site-packages": true, "third_party": true}
)

// credFileKind decides whether and how a file is read for APPCFG-011. The
// shared test-path and example-file helpers decide first; the extra
// directories and names are the ones a credential is routinely a fixture in.
func credFileKind(path string, hasLang bool) credKind {
	p := strings.ReplaceAll(strings.ToLower(path), "\\", "/")
	segs := strings.Split(p, "/")
	base := segs[len(segs)-1]
	for _, d := range segs[:len(segs)-1] {
		if skipDirs[d] {
			return credNone
		}
	}
	if source.IsTestPath(path) || signingTestPath(path) || exampleFile(path) {
		return credNone
	}
	for _, w := range []string{"mock", "fixture", ".min.", "i18n", "locale", "translation", "-lock", ".lock"} {
		if strings.Contains(base, w) {
			return credNone
		}
	}
	for _, w := range []string{"readme", "messages", "validationmessages", "lang"} {
		if strings.HasPrefix(base, w) {
			return credNone
		}
	}
	ext := filepath.Ext(base)
	switch {
	case hasLang || credCodeExt[ext]:
		return credCode
	case credConfigExt[ext], strings.HasPrefix(base, ".env"), base == "dockerfile", strings.HasPrefix(base, "dockerfile."), ext == ".dockerfile":
		return credConfig
	}
	return credNone
}

var (
	// A name, with an optional opening quote (a JSON or dict key) and the
	// closing quote or bracket of a key or subscript, then an assignment
	// operator. Group 1 is the opening quote, 2 the name, 3 the operator.
	credAssign = regexp.MustCompile(`(?:^|[^\w$@.-])(["']?)([@$]?[A-Za-z_][\w.-]*)(?:["']\]|["']|\])?(?:\s*:\s*[A-Za-z_][\w.<>\[\]?]*)?(?:\s+(?:string|str|String|\[\]byte))?\s*(:=|=>|=|:)`)

	credLitPat = `(?:"([^"\n]*)"|'([^']*)')`
	credNamePt = `([@$]?[A-Za-z_][\w.]*(?:\(\))?)`
	// A literal compared with a name.
	credCmpNameFirst = regexp.MustCompile(`(?:^|[^\w$@.-])` + credNamePt + `(?:["']?\])?\s*===?\s*` + credLitPat)
	credCmpLitFirst  = regexp.MustCompile(credLitPat + `\s*===?\s*` + credNamePt)
	credEqualsName   = regexp.MustCompile(`(?:^|[^\w$@.-])` + credNamePt + `\.(?:equals|equalsIgnoreCase|contentEquals)\(\s*` + credLitPat + `\s*\)`)
	credEqualsLit    = regexp.MustCompile(credLitPat + `\.(?:equals|equalsIgnoreCase)\(\s*` + credNamePt + `\s*\)`)

	credEnvCall   = regexp.MustCompile(`^(?:[\w$]+\.)*(?:getenv|get|getOrDefault|getProperty|env|fetch|config|lookup|getString|getValue|getEnv)\s*\(\s*(?:"[^"\n]*"|'[^'\n]*')\s*,\s*(?:(?:default|fallback)\s*=\s*)?`)
	credEnvOr     = regexp.MustCompile(`^[\w.$\[\]"'()]+?\s*(?:\|\||\?\?|\?:|\bor\b)\s*`)
	credOrElse    = regexp.MustCompile(`\.orElse\(\s*`)
	credShellDflt = regexp.MustCompile(`\$\{[A-Za-z_]\w*:?-([^}"'\s]+)\}`)
	// A file's leading comment calling the configuration a stand-in.
	credDocumented = regexp.MustCompile(`(?i)\b(?:placeholder|dummy|fake|not (?:a )?real|example (?:config|settings|values|file|env)|sample (?:config|settings|values|file|env)|template)\b`)
	credVariable   = regexp.MustCompile(`^\s*variable\s+"([^"]+)"`)
	credDefault    = regexp.MustCompile(`^\s*default\s*=\s*`)
)

// credCand is one name and literal found on a line.
type credCand struct {
	name, val string
	pos       int // offset of the name (or its opening quote) in the file
	compare   bool
}

// scanDefaultCredFile is scanDefaultCred for a file read by extension.
func scanDefaultCredFile(path string, content []byte) []findings.Finding {
	lang, hasLang := langByExt[strings.ToLower(filepath.Ext(path))]
	return scanDefaultCred(path, content, lang, hasLang)
}

var credHints = [][]byte{[]byte("ass"), []byte("ASS"), []byte("pwd"), []byte("PWD"), []byte("Pwd")}

const maxCredFile = 2 << 20

// scanDefaultCred reports the default-credential lines of one file.
func scanDefaultCred(path string, content []byte, lang lexctx.Lang, hasLang bool) []findings.Finding {
	kind := credFileKind(path, hasLang)
	if kind == credNone || len(content) > maxCredFile || !hasAny(content, credHints) || source.IsGenerated(content) {
		return nil
	}
	if documentedAsExample(content) {
		return nil
	}
	var masked []byte
	if hasLang {
		masked = lexctx.MaskNonCode(lang, content)
	}
	ext := strings.ToLower(filepath.Ext(path))
	base := strings.ToLower(filepath.Base(path))
	shellLike := ext == ".sh" || ext == ".bash" || ext == ".zsh" || strings.HasPrefix(base, ".env") || ext == ".env" || strings.Contains(base, "dockerfile")
	keepHash := ext == ".properties"
	isTF := ext == ".tf"

	rawLines := strings.Split(string(content), "\n")
	cands := make([][]credCand, len(rawLines))
	off := 0
	pendingVar, pendingAt := "", -10
	for i, line := range rawLines {
		lineOff := off
		off += len(line) + 1
		if len(line) > 2000 || isCommentLine(line, kind) {
			continue
		}
		if isTF {
			if m := credVariable.FindStringSubmatch(line); m != nil {
				pendingVar, pendingAt = m[1], i
			} else if loc := credDefault.FindStringIndex(line); loc != nil && i-pendingAt <= 4 && isCredentialName(pendingVar) {
				if v, ok := parseValue(line[loc[1]:], kind, shellLike, keepHash); ok {
					cands[i] = append(cands[i], credCand{name: pendingVar, val: v, pos: lineOff + loc[0]})
				}
			}
		}
		cands[i] = append(cands[i], lineAssignments(line, lineOff, kind, shellLike, keepHash)...)
		cands[i] = append(cands[i], lineComparisons(line, lineOff)...)
	}

	var out []findings.Finding
	r := defaultCredRules[0]
	var results map[int]bool // lines of a list of results, read when first asked
	for i, cs := range cands {
		for _, c := range cs {
			if hasLang && (c.pos >= len(masked) || masked[c.pos] != content[c.pos]) {
				continue // in a comment or a string
			}
			if !isDefaultCredential(c, cands, i) {
				continue
			}
			if lang == lexctx.LangGo && !c.compare && strings.EqualFold(c.val, "pass") {
				if results == nil {
					results = resultListLines(content)
				}
				if results[i+1] {
					continue
				}
			}
			out = append(out, findings.Finding{
				RuleID: r.id, Severity: r.severity, Confidence: r.conf(),
				Message:  r.message + " (" + c.name + ")",
				Location: findings.Location{FilePath: path, StartLine: i + 1, EndLine: i + 1},
				Metadata: map[string]string{"cwe": r.cwe, "language": langOf(lang, hasLang)},
			})
			break // one finding per line
		}
	}
	return out
}

func langOf(lang lexctx.Lang, hasLang bool) string {
	if hasLang {
		return lang.String()
	}
	return ""
}

func hasAny(content []byte, needles [][]byte) bool {
	for _, n := range needles {
		if bytes.Contains(content, n) {
			return true
		}
	}
	return false
}

// isCommentLine reports a line that starts a comment in the file's kind.
func isCommentLine(line string, kind credKind) bool {
	t := strings.TrimSpace(line)
	switch {
	case strings.HasPrefix(t, "#"), strings.HasPrefix(t, "//"), strings.HasPrefix(t, "/*"), strings.HasPrefix(t, "*"):
		return true
	case kind == credConfig && (strings.HasPrefix(t, ";") || strings.HasPrefix(t, "!")):
		return true
	}
	return false
}

// isDefaultCredential decides on one candidate. A comparison counts for any
// literal of three or more characters; an assignment for a dictionary value or
// one equal to a username literal on the same or an adjacent line.
func isDefaultCredential(c credCand, all [][]credCand, line int) bool {
	if !isCredentialName(c.name) || !isLiteralValue(c.val) {
		return false
	}
	if c.compare {
		return len(c.val) >= 3 && !isEmptyWord(c.val)
	}
	if isLabelValue(c.name, c.val) {
		return false
	}
	if defaultPasswords[strings.ToLower(c.val)] {
		return true
	}
	if len(c.val) < 3 {
		return false
	}
	for j := max(0, line-1); j <= line+1 && j < len(all); j++ {
		for _, u := range all[j] {
			if !u.compare && isUserName(u.name) && strings.EqualFold(u.val, c.val) {
				return true
			}
		}
	}
	return false
}

func isEmptyWord(v string) bool {
	switch strings.ToLower(v) {
	case "none", "null", "nil", "undefined", "true", "false":
		return true
	}
	return false
}

// isLiteralValue rejects a value that is a reference or placeholder.
func isLiteralValue(v string) bool {
	if strings.TrimSpace(v) == "" || strings.ContainsAny(v, "<>\n") || strings.Contains(v, "${") ||
		strings.Contains(v, "{{") || strings.Contains(v, "%(") || strings.HasPrefix(v, "$") {
		return false
	}
	return !strings.ContainsAny(v, " \t")
}

// lineAssignments finds every name = literal on a line, for credential names
// and for user names (a password equal to the user name on the line).
func lineAssignments(line string, lineOff int, kind credKind, shellLike, keepHash bool) []credCand {
	var out []credCand
	for _, m := range credAssign.FindAllStringSubmatchIndex(line, -1) {
		name := line[m[4]:m[5]]
		op := line[m[6]:m[7]]
		rest := line[m[1]:]
		if (op == "=" || op == ":") && strings.HasPrefix(rest, op) {
			continue // a == comparison or a :: scope, not an assignment
		}
		if !isCredentialName(name) && !isUserName(name) {
			continue
		}
		v, ok := parseValue(rest, kind, shellLike, keepHash)
		if !ok {
			continue
		}
		pos := m[4]
		if m[3] > m[2] {
			pos = m[2]
		}
		out = append(out, credCand{name: name, val: v, pos: lineOff + pos})
	}
	return out
}

// lineComparisons finds every credential compared with a literal.
func lineComparisons(line string, lineOff int) []credCand {
	if !strings.Contains(line, "==") && !strings.Contains(line, ".equals") && !strings.Contains(line, ".contentEquals") {
		return nil
	}
	var out []credCand
	add := func(re *regexp.Regexp, nameGroup, litGroup int) {
		for _, m := range re.FindAllStringSubmatchIndex(line, -1) {
			g := func(i int) string {
				if m[2*i] < 0 {
					return ""
				}
				return line[m[2*i]:m[2*i+1]]
			}
			val := g(litGroup)
			if val == "" {
				val = g(litGroup + 1)
			}
			out = append(out, credCand{name: g(nameGroup), val: val, pos: lineOff + m[2*nameGroup], compare: true})
		}
	}
	add(credCmpNameFirst, 1, 2)
	add(credCmpLitFirst, 3, 1)
	add(credEqualsName, 1, 2)
	add(credEqualsLit, 3, 1)
	return out
}

// parseValue reads the literal a right-hand side holds: a quoted string, the
// fallback of an environment lookup, a shell ${X:-default}, or, in a
// configuration file, a bare token. In code a bare token counts only when it is
// all digits (123456).
func parseValue(rhs string, kind credKind, shellLike, keepHash bool) (string, bool) {
	rhs = strings.TrimSpace(rhs)
	if rhs == "" {
		return "", false
	}
	if v, ok := leadingLiteral(rhs); ok {
		return v, true
	}
	if rhs[0] == '"' || rhs[0] == '\'' || rhs[0] == '`' {
		return "", false // an unterminated or concatenated literal
	}
	if m := credEnvCall.FindString(rhs); m != "" {
		return leadingLiteral(rhs[len(m):])
	}
	if m := credEnvOr.FindString(rhs); m != "" {
		return leadingLiteral(rhs[len(m):])
	}
	if loc := credOrElse.FindStringIndex(rhs); loc != nil {
		return leadingLiteral(rhs[loc[1]:])
	}
	if shellLike {
		if m := credShellDflt.FindStringSubmatch(rhs); m != nil {
			return m[1], true
		}
	}
	tok := bareToken(rhs, keepHash)
	if tok == "" {
		return "", false
	}
	if kind == credConfig {
		return tok, true
	}
	if strings.Trim(tok, "0123456789") == "" {
		return tok, true
	}
	return "", false
}

// leadingLiteral reads a quoted literal at the start of s. A literal that is
// concatenated, formatted or interpolated is not a literal value.
func leadingLiteral(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && strings.ContainsRune("rbuRBU", rune(s[0])) && (s[1] == '"' || s[1] == '\'') {
		s = s[1:]
	}
	if s == "" || (s[0] != '"' && s[0] != '\'' && s[0] != '`') {
		return "", false
	}
	end := strings.IndexByte(s[1:], s[0])
	if end < 0 {
		return "", false
	}
	val, rest := s[1:1+end], strings.TrimSpace(s[end+2:])
	switch {
	case strings.HasPrefix(rest, "+"), strings.HasPrefix(rest, "%"), strings.HasPrefix(rest, "*"):
		return "", false
	case strings.HasPrefix(rest, "."):
		for _, ok := range []string{".toCharArray", ".encode", ".trim", ".strip", ".getBytes", ".to_string", ".toString", ".into", ".toLowerCase", ".toUpperCase"} {
			if strings.HasPrefix(rest, ok) {
				return val, true
			}
		}
		return "", false
	}
	return val, true
}

// bareToken is an unquoted value without a trailing comment or separator.
func bareToken(rhs string, keepHash bool) string {
	if !keepHash {
		if i := strings.Index(rhs, " #"); i >= 0 {
			rhs = rhs[:i]
		}
	}
	rhs = strings.TrimRight(strings.TrimSpace(rhs), ",;}) ")
	if rhs == "" || strings.ContainsAny(rhs, " \t\"'`") {
		return ""
	}
	return rhs
}

// documentedAsExample reports a file whose leading comment block says it holds
// placeholder, dummy or example values.
func documentedAsExample(content []byte) bool {
	var head strings.Builder
	for i, line := range strings.SplitN(string(content), "\n", 21) {
		if i == 20 {
			break
		}
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if !isCommentLine(t, credConfig) && !strings.HasPrefix(t, "<!--") && !strings.HasSuffix(t, "*/") {
			break
		}
		head.WriteString(t + "\n")
	}
	return credDocumented.MatchString(head.String())
}
