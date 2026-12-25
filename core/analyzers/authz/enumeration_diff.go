package authz

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// AUTHN-005, THE SECOND READING: TWO DIFFERENT REJECTIONS.
//
//	A record is looked up by an identifier the caller sent -- an e-mail
//	address, a username, a login, a handle, a phone number. When nothing
//	matches, the code answers one way ("No borrower found for that email",
//	404); when a record matches but is then refused -- a wrong password or
//	verifier, a disabled account, a role that does not qualify -- it answers
//	another way ("Referral code is invalid", 400). The difference tells any
//	caller which identifiers have an account, whatever the messages say: the
//	first reading (enumeration.go) needs the words "not found" on an
//	authentication path; this one needs only the two answers to differ.
//
// COUNTEREXAMPLES, not reported:
//   - both branches give the same answer (status, exception type and text):
//     "Invalid credentials" either way;
//   - the second refusal is reached only after the secret was checked (a
//     disabled account reported after a correct password tells nothing to a
//     caller who does not hold the password);
//   - a lookup by an id the caller holds (findById, a path id): a 404 there
//     says nothing about accounts;
//   - a check of the input itself (`if not email:`) rather than of a record;
//   - a second condition about something else (an input check, a token in
//     the request) rather than the record or a secret compared with it;
//   - presence answers ("already registered") on a sign-up form, which the
//     first reading also leaves out.
//
// WHERE IT IS REPORTED: at the "missing" branch.

// missingBranchRes name the variable an `if` tests for absence. Read on code
// with strings and comments blanked.
var missingBranchRes = []*regexp.Regexp{
	regexp.MustCompile(`\bif\s*\(\s*!\s*\$?(\w+)\s*\)`),
	regexp.MustCompile(`\bif\s*\(\s*\$?(\w+)\s*(?:===?|\bis)\s*(?:null|undefined|nil|None|NULL)\s*\)`),
	regexp.MustCompile(`\bif\s*\(\s*\$?(\w+)\s*\.\s*isEmpty\s*\(\s*\)\s*\)`),
	regexp.MustCompile(`\bif\s*\(\s*!\s*(\w+)\s*\.\s*isPresent\s*\(\s*\)\s*\)`),
	regexp.MustCompile(`\bif\s*\(\s*(?:empty|is_null)\s*\(\s*\$(\w+)\s*\)\s*\)`),
	regexp.MustCompile(`\bif\s+(\w+)\s*==\s*nil\s*\{`),
	regexp.MustCompile(`^\s*if\s+not\s+(\w+)\s*:`),
	regexp.MustCompile(`^\s*if\s+(\w+)\s+is\s+None\s*:`),
	regexp.MustCompile(`^\s*(?:unless\s+(\w+)|if\s+(\w+)\s*\.\s*(?:nil|blank)\?)\s*$`),
	regexp.MustCompile(`\S.*\b(?:unless\s+(\w+)|if\s+(\w+)\s*\.\s*(?:nil|blank)\?)\s*$`), // Ruby modifier: answer first
}

// memberMissRe: `if handle not in known:` -- the identifier itself is
// looked up in a table.
var memberMissRe = regexp.MustCompile(`^\s*if\s+(\w+)\s+not\s+in\s+[\w.]+\s*:`)

// diffLookupRe: the assignment calls something that finds a record.
var diffLookupRe = regexp.MustCompile(`(?i)\b(?:find\w*|get\w*|fetch\w*|load\w*|lookup\w*|query\w*|select\w*|first\w*|single\w*|one|filter\w*|where|exists?|retrieve\w*|search\w*|resolve\w*|by_?\w*)\s*[(!]`)

// identityWords end an identifier that names an identity.
var identityWords = []string{"email", "e_mail", "emailaddress", "email_address", "username", "user_name", "login", "loginid", "login_id", "loginname", "login_name", "handle", "phone", "phonenumber", "phone_number", "mobile", "msisdn", "nickname"}

// isIdentityIdent reports whether an identifier names an identity: the word
// ends it and starts at its beginning, after an underscore or at a camelCase
// hump (userEmail, user_email, handle -- not handleCallback, not emailSent).
func isIdentityIdent(id string) bool {
	low := strings.ToLower(id)
	for _, w := range identityWords {
		if !strings.HasSuffix(low, w) {
			continue
		}
		at := len(id) - len(w)
		if at == 0 || id[at-1] == '_' || id[at-1] == '$' || (id[at-1] >= 'a' && id[at-1] <= 'z' && id[at] >= 'A' && id[at] <= 'Z') {
			return true
		}
	}
	return false
}

var identRe = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)

// flagKeyRe: `email: true` in a select or include block names a column to
// return, not the key looked up.
var flagKeyRe = regexp.MustCompile(`^\s*:\s*(?:true|false|1|0)\b`)

// hasIdentityKey reports whether code names an identity outside a
// select/include flag.
func hasIdentityKey(code string) bool {
	for _, m := range identRe.FindAllStringIndex(code, -1) {
		if isIdentityIdent(code[m[0]:m[1]]) && !flagKeyRe.MatchString(code[m[1]:]) {
			return true
		}
	}
	return false
}

// answerRe: the branch answers the caller.
var answerRe = regexp.MustCompile(`\b(?:return|throw|raise|abort|halt)\b|\b(?:res|reply|response|ctx|c|w|resp)\s*\.\s*(?:status|code|send|json|redirect|render|JSON|Error|WriteHeader|String|AbortWithStatus\w*)\b|\b(?:flash|render|redirect_to|redirect|jsonify)\s*[(!\s]|\bhttp\s*\.\s*Error\b|\bmodel\s*\.\s*addAttribute\b|\bUi\s*\.\s*error\b`)

// okAnswerRe: a success, not a rejection.
var okAnswerRe = regexp.MustCompile(`\b(?:200|201|204)\b|HttpStatus\s*\.\s*OK\b|\bok\s*:\s*true\b|StatusOK\b`)

var statusRes = []*regexp.Regexp{
	regexp.MustCompile(`\b(4\d\d)\b`),
	regexp.MustCompile(`HttpStatus(?:Code)?\s*\.\s*(\w+)`),
	regexp.MustCompile(`status\s*\.\s*HTTP_(\d+)`),
	regexp.MustCompile(`http\s*\.\s*Status(\w+)`),
	regexp.MustCompile(`StatusCodes\s*\.\s*Status(\d+)`),
	regexp.MustCompile(`status:\s*:(\w+)`),
}

var exceptionRe = regexp.MustCompile(`\b(?:new\s+)?(\w*(?:Exception|Error))\s*\(|\b(notFound|forbidden|unauthorized|badRequest|conflict|NotFound|Forbidden|Unauthorized|BadRequest|Conflict)\s*\(`)

// secretCheckRe: a secret is compared or verified.
const secretWord = `\w*(?:[Pp]assword|PASSWORD|[Pp]asswd|[Pp]assphrase|[Vv]erifier|[Ss]ecret|[Pp]in|PIN|[Oo]tp|OTP|[Tt]oken|[Cc]ode|[Hh]ash|[Dd]igest)\w*`

var secretCheckRe = regexp.MustCompile(`(?i:compare\w*|check_?password\w*|checkpw|verify\w*|matches|password_verify|authenticate)\s*\(|(?:!==?|==|!=)\s*[\w.$\[\]]*` + secretWord + `|` + secretWord + `[\w.$\[\]()]*\s*(?:!==?|==|!=)`)

var condLineRe = regexp.MustCompile(`^\s*(?:if|unless|elif|elsif|else\s+if)\b|\bif\s*\(`)

// rubyCondRe: a Ruby condition, also as a modifier after the statement.
var rubyCondRe = regexp.MustCompile(`\b(?:if|unless)\s`)

// diffLogRe: a log call, not an answer.
var diffLogRe = regexp.MustCompile(`\b(?:log|logger|LOG|LOGGER|logging|console|_log|Log|audit\w*|auditService)\s*\.\s*\w+\s*\(|\bSystem\s*\.\s*(?:out|err)\b|^\s*print\s*\(|\bputs\b`)

// rejection is how a branch answers the caller.
type rejection struct {
	status, exception string
	messages          []string
}

func (r rejection) same(o rejection) bool {
	return r.status == o.status && r.exception == o.exception && slices.Equal(r.messages, o.messages)
}

// srcLines holds a file's lines, raw and with strings and comments blanked,
// and each line's start offset.
type srcLines struct {
	raw, code []string
	start     []int
	strs      []lexctx.Region
	content   []byte
}

func splitSrc(lang lexctx.Lang, raw []byte) *srcLines {
	code := lexctx.MaskNonCode(lang, raw)
	s := &srcLines{content: raw}
	off := 0
	for _, l := range strings.SplitAfter(string(raw), "\n") {
		if l == "" {
			continue
		}
		s.start = append(s.start, off)
		s.raw = append(s.raw, strings.TrimRight(l, "\r\n"))
		s.code = append(s.code, strings.TrimRight(string(code[off:off+len(l)]), "\r\n"))
		off += len(l)
	}
	for _, r := range lexctx.Classify(lang, raw) {
		if r.Kind == lexctx.KindString {
			s.strs = append(s.strs, r)
		}
	}
	return s
}

// messages returns the text of the string literals from offset from to to.
func (s *srcLines) messages(from, to int) []string {
	var out []string
	for _, r := range s.strs {
		if r.Start < from || r.Start >= to {
			continue
		}
		t := strings.Trim(string(s.content[r.Start:r.End]), "\"'`")
		// A message has a space or reads like an error code; a bare word is a
		// key or a value compared against.
		if strings.Contains(t, " ") || strings.Count(t, "_") >= 2 {
			out = append(out, t)
		}
	}
	return out
}

// branchEnd returns the index of the last line of the branch opened at i.
func (s *srcLines) branchEnd(lang lexctx.Lang, i int) int {
	line := s.code[i]
	trimmed := strings.TrimSpace(line)
	switch lang {
	case lexctx.LangPython:
		ind := indentOf(s.raw[i])
		j := i
		for k := i + 1; k < len(s.raw) && k <= i+5; k++ {
			if strings.TrimSpace(s.raw[k]) == "" {
				continue
			}
			if indentOf(s.raw[k]) <= ind {
				break
			}
			j = k
		}
		return j
	case lexctx.LangRuby:
		if !strings.HasPrefix(trimmed, "if") && !strings.HasPrefix(trimmed, "unless") {
			return i // a modifier: the answer is on this line
		}
		for k := i + 1; k < len(s.raw) && k <= i+5; k++ {
			t := strings.TrimSpace(s.code[k])
			if t == "end" || strings.HasPrefix(t, "else") || strings.HasPrefix(t, "elsif") {
				return k - 1
			}
		}
		return i
	}
	if !strings.HasSuffix(trimmed, "{") && (!strings.HasSuffix(trimmed, ")") || strings.Count(trimmed, "(") != strings.Count(trimmed, ")")) {
		return i // a one-line branch
	}
	for k := i + 1; k < len(s.raw) && k <= i+5; k++ {
		t := strings.TrimSpace(s.code[k])
		if strings.HasPrefix(t, "}") {
			return k - 1
		}
		if !strings.HasSuffix(trimmed, "{") && t != "" { // braceless: one statement
			return k
		}
	}
	return min(i+5, len(s.raw)-1)
}

func indentOf(l string) int {
	n := 0
	for n < len(l) && (l[n] == ' ' || l[n] == '\t') {
		n++
	}
	return n
}

// answerOf reads the rejection given in lines i..j; ok is false when the
// branch does not answer the caller with a refusal.
func (s *srcLines) answerOf(i, j int) (rejection, bool) {
	var code strings.Builder
	var msgs []string
	from := -1
	for k := i; k <= j; k++ {
		if diffLogRe.MatchString(s.code[k]) {
			continue // a log call is not the answer, nor its text
		}
		c := s.code[k]
		lineFrom := s.start[k]
		if from < 0 {
			m := answerRe.FindStringIndex(c)
			if m == nil {
				continue
			}
			from = s.start[k] + m[0]
			lineFrom = from
			c = c[m[0]:]
		}
		code.WriteString(c)
		code.WriteByte('\n')
		msgs = append(msgs, s.messages(lineFrom, s.start[k]+len(s.raw[k])+1)...)
	}
	if from < 0 {
		return rejection{}, false
	}
	t := code.String()
	var r rejection
	for _, re := range statusRes {
		if m := re.FindStringSubmatch(t); m != nil {
			r.status = m[1]
			break
		}
	}
	if okAnswerRe.MatchString(t) && r.status == "" {
		return rejection{}, false
	}
	if m := exceptionRe.FindStringSubmatch(t); m != nil {
		r.exception = m[1] + m[2]
	}
	slices.Sort(msgs)
	r.messages = msgs
	if r.status == "" && r.exception == "" && len(r.messages) == 0 {
		return rejection{}, false
	}
	return r, true
}

// scanDifferentialEnumeration reports AUTHN-005 where a lookup by a
// caller-sent identifier answers "missing" and "refused" differently. skip
// holds lines the first reading already reported.
func scanDifferentialEnumeration(path string, lang lexctx.Lang, raw []byte, skip map[int]bool) []findings.Finding {
	if !mayDiffer(raw) {
		return nil
	}
	s := splitSrc(lang, raw)
	var out []findings.Finding
	for i, c := range s.code {
		if len(c) > 400 {
			continue
		}
		v, member := missingVar(c)
		if v == "" {
			continue
		}
		if member != isIdentityIdent(v) {
			continue // the identifier looked up in a table, or a record -- not the input itself
		}
		if !member && !lookedUpByIdentity(s, v, i) {
			continue
		}
		end := s.branchEnd(lang, i)
		first, ok := s.answerOf(i, end)
		if !ok {
			continue
		}
		if second, found := secondRejection(s, lang, v, end+1); found && !second.same(first) {
			line := i + 1
			if reportedIn(skip, line, end+1) {
				continue // the first reading already reported this branch's message
			}
			out = append(out, findings.Finding{
				RuleID:     EnumerationRuleID,
				Severity:   findings.SeverityMedium,
				Confidence: findings.ConfidenceMedium,
				Message:    "A lookup by a caller-sent identifier answers \"no such record\" differently from \"record refused\", so a caller can tell which accounts exist",
				Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
				Metadata:   map[string]string{"cwe": "CWE-204", "language": lang.String(), "form": "differential"},
			})
		}
	}
	return out
}

// scanAllEnumeration runs both readings of AUTHN-005 on one file: the
// message read with msgLang, the two answers with lang (Kotlin is read as
// Java for the message, as itself for its code).
func scanAllEnumeration(path string, msgLang, lang lexctx.Lang, raw []byte) []findings.Finding {
	out := scanEnumeration(path, msgLang, raw)
	if keyedLookupOnly[lang] && len(out) > 0 {
		out = afterIdentityLookup(lang, raw, out)
	}
	reported := map[int]bool{}
	for _, f := range out {
		reported[f.Location.StartLine] = true
	}
	return append(out, scanDifferentialEnumeration(path, lang, raw, reported)...)
}

// keyedLookupOnly: languages whose message reading also needs the account
// to have been looked up by an identity just above the message. Their
// handlers say "user not found" for a lookup by the session's own subject
// or a path id (setPassword(UserID(c))), which tells a caller nothing.
var keyedLookupOnly = map[lexctx.Lang]bool{lexctx.LangGo: true, lexctx.LangCSharp: true, lexctx.LangPHP: true, lexctx.LangRuby: true}

// afterIdentityLookup keeps the findings with a lookup keyed by an identity
// in the ten lines above them.
func afterIdentityLookup(lang lexctx.Lang, raw []byte, fs []findings.Finding) []findings.Finding {
	s := splitSrc(lang, raw)
	var out []findings.Finding
	for _, f := range fs {
		i := f.Location.StartLine - 1
		for j := i; j >= 0 && j >= i-10; j-- {
			c := s.code[j]
			if diffLookupRe.MatchString(c) && hasIdentityKey(c) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

func reportedIn(lines map[int]bool, from, to int) bool {
	for l := from; l <= to; l++ {
		if lines[l] {
			return true
		}
	}
	return false
}

func missingVar(code string) (string, bool) {
	if m := memberMissRe.FindStringSubmatch(code); m != nil {
		return m[1], true
	}
	for _, re := range missingBranchRes {
		if m := re.FindStringSubmatch(code); m != nil {
			for _, g := range m[1:] {
				if g != "" {
					return g, false
				}
			}
		}
	}
	return "", false
}

// lookedUpByIdentity reports whether v was assigned, in the eight lines
// above i, from a lookup keyed by an identity.
func lookedUpByIdentity(s *srcLines, v string, i int) bool {
	assign := regexp.MustCompile(`(?:^|[^\w$.])\$?` + srcfile.Quote(v) + `\b\s*(?:[:,][^=\n]*)?:?=[^=>]`)
	for j := i - 1; j >= 0 && j >= i-8; j-- {
		if !assign.MatchString(s.code[j]) {
			continue
		}
		src := strings.Join(s.code[j:i], "\n")
		return diffLookupRe.MatchString(src) && hasIdentityKey(src)
	}
	return false
}

// secondRejection finds, within twelve lines from `from`, a branch that
// refuses the record v (or a secret compared with it) and returns its answer.
func secondRejection(s *srcLines, lang lexctx.Lang, v string, from int) (rejection, bool) {
	ref := regexp.MustCompile(`(?:^|[^\w$])\$?` + srcfile.Quote(v) + `\b`)
	for j := from; j < len(s.code) && j < from+12; j++ {
		c := s.code[j]
		cond := c
		if lang == lexctx.LangRuby {
			m := rubyCondRe.FindStringIndex(c)
			if m == nil {
				continue
			}
			cond = c[m[0]:]
		} else if !condLineRe.MatchString(c) {
			continue
		}
		refs := ref.MatchString(cond)
		secret := secretCheckRe.MatchString(cond)
		if !refs && !secret {
			continue
		}
		if !secret {
			for k := from; k < j; k++ {
				if secretCheckRe.MatchString(s.code[k]) {
					return rejection{}, false // the refusal comes only after a correct secret
				}
			}
		}
		r, ok := s.answerOf(j, s.branchEnd(lang, j))
		if !ok {
			continue
		}
		return r, true
	}
	return rejection{}, false
}

// mayDiffer is a cheap prefilter: the file names an identity.
func mayDiffer(raw []byte) bool {
	low := strings.ToLower(string(raw))
	for _, w := range []string{"mail", "username", "user_name", "login", "handle", "phone", "mobile", "msisdn", "nickname"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}
