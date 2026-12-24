// Package respleak reports a secret written into an HTTP response or a
// server-rendered view (CWE-200).
//
// THE PROPOSITION. RESPLEAK-001 claims one of two things about an expression
// that writes a response -- Express res.json/res.send, Fastify reply.send,
// Next.js NextResponse.json, a NestJS/Fastify handler's returned object,
// Flask jsonify, Django JsonResponse, a model's serialize()/to_dict()/toJSON(),
// a Spring controller's returned Map.of / ResponseEntity / model attribute,
// Gin c.JSON, an ASP.NET Ok(new {...}), Laravel ->json(), Rails render json:
//
//	R  a STORED secret is read back to the client: a key such as
//	   "signingSecret", "datasourcePwd" or "apiKey" carrying a value, or a read
//	   such as endpoint.getSecret(), cfg.getSigningKey(), w.secret.
//	V  an out-of-band verifier is handed to whoever made the request: a
//	   resetToken, verificationCode, otp or reset link, which exists to travel
//	   by e-mail or SMS to the account's owner and nowhere else.
//
// A stored secret that reaches a response can be replayed by anyone who can
// read that response -- every browser extension, proxy log and support
// screenshot. A verifier returned to the requester lets anyone who knows an
// address take the account over.
//
// WHAT IS NOT REPORTED. A credential minted by this handler and returned once
// on creation -- a 201 response, or a handler registered for POST -- is how
// API-key and webhook-secret creation is designed, so an R key there is not
// reported (V is: a forgot-password handler is a POST). A masked or boolean
// read (getSecret() != null, secret.slice(-4), mask(key)), a literal, an
// object literal or a value that is undefined/null unless generated, and a
// secret passed into an ordinary call inside the response (auth.login(b.password))
// are not the secret going out.
package respleak

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is RESPLEAK-001.
const RuleID = "RESPLEAK-001"

// Analyzer reports secrets written into HTTP responses.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Secret written into the HTTP response: a stored secret (webhook signing secret, API key, password, private key) read back to the client, " +
			"or a password-reset token, verification code or reset link returned to the requester instead of only being sent to the account's owner (CWE-200)",
		Severity: findings.SeverityMedium,
		// Medium: the response expression and the secret's name are read from
		// the source; whether the name holds what it says is not proven.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"information-exposure", "secrets", "cwe-200", "cwe-640", "owasp-a01"},
		Remediation: "Never return a stored secret: return whether it is set and its last four characters, and let the owner rotate it. " +
			"Return a newly created key or webhook secret once, in the creation response only. " +
			"Send a reset token, verification code or reset link only through the channel that proves ownership (e-mail, SMS), " +
			"and answer the request with the same message whether or not the account exists.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/200.html",
			"https://cwe.mitre.org/data/definitions/640.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-200"},
	})
	return rs
}

// ScanArtifacts reports secrets written into responses.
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

// kind of exposure.
const (
	kindStored   = 'R'
	kindVerifier = 'V'
)

type hit struct {
	at   int
	kind byte
	name string
}

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	spec := specFor(lang)
	if spec == nil || !mayLeak.Match(content) {
		return nil
	}
	raw := string(content)
	kv := keyView(lang, content)
	handlerFile := spec.ctrl != nil && spec.ctrl.MatchString(raw)

	var hits []hit
	scanSinks := func(sinks []*regexp.Regexp, verifierOnly bool) {
		for _, re := range sinks {
			for _, m := range re.FindAllStringIndex(kv, -1) {
				open := m[1]
				if open > 0 && (kv[open-1] == '(' || kv[open-1] == '{' || kv[open-1] == '[') {
					open--
				}
				end := spanEnd(kv, open)
				span := kv[m[1]:end]
				if verifierOnly && !responseShaped.MatchString(span) {
					continue
				}
				created := -1
				for _, h := range hitsIn(span) {
					if h.kind == kindStored {
						if verifierOnly {
							continue
						}
						if created < 0 {
							created = 0
							if creation(raw, kv, m[0]) {
								created = 1
							}
						}
						if created == 1 {
							continue
						}
					}
					h.at += m[1]
					hits = append(hits, h)
				}
			}
		}
	}
	scanSinks(spec.sinks, false)
	if handlerFile {
		scanSinks(spec.handlerSinks, false)
	} else {
		scanSinks(spec.verifierReturn, true)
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
		msg := "Stored secret written into the HTTP response: " + h.name + " is read back to the client (CWE-200)"
		if h.kind == kindVerifier {
			msg = "Out-of-band verifier returned to the requester: " + h.name + " belongs in the e-mail or SMS to the account's owner, not in the response (CWE-200)"
		}
		out = append(out, findings.Finding{
			RuleID:     RuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    msg,
			Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata:   map[string]string{"cwe": "CWE-200", "language": lang.String()},
		})
	}
	return out
}

// mayLeak is a cheap prefilter: a file naming no secret or verifier cannot
// match.
var mayLeak = regexp.MustCompile(`(?i)secret|passw|pwd|apikey|api_key|privatekey|private_key|signingkey|signing_key|credential|cred\b|reset_?token|reset_?link|reset_?url|verification|verify_?code|otp|sms_?code|auth_?code|magic_?link|activation_?code|recovery_?code|internal_?key|access_?key|totp`)

// keyView returns content with comments blanked and string bodies blanked,
// except a string that is itself a key -- "signingSecret": / "k", v / 'k' =>
// / "k" to v -- whose text is kept. Offsets are unchanged.
func keyView(lang lexctx.Lang, content []byte) string {
	out := lexctx.MaskNonCode(lang, content)
	for _, r := range lexctx.Classify(lang, content) {
		if r.Kind != lexctx.KindString || r.End-r.Start < 3 {
			continue
		}
		body := content[r.Start+1 : r.End-1]
		if !keyString.Match(body) || !followedByKeySep(out, r.End) {
			continue
		}
		copy(out[r.Start:r.End], content[r.Start:r.End])
	}
	return string(out)
}

var keyString = regexp.MustCompile(`^[A-Za-z_][\w.\-]*$`)

func followedByKeySep(b []byte, i int) bool {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	if i >= len(b) {
		return false
	}
	switch {
	case b[i] == ':' || b[i] == ',':
		return true
	case b[i] == '=' && i+1 < len(b) && b[i+1] == '>':
		return true
	case b[i] == 't' && i+2 < len(b) && b[i+1] == 'o' && (b[i+2] == ' ' || b[i+2] == '\t'):
		return true // Kotlin mapOf("k" to v)
	}
	return false
}

// spanEnd returns the end of the bracketed expression at or after i, or the
// end of the statement when none opens first.
func spanEnd(s string, i int) int {
	depth, opened := 0, false
	limit := min(len(s), i+3000)
	for j := i; j < limit; j++ {
		switch c := s[j]; c {
		case '(', '[', '{':
			depth++
			opened = true
		case ')', ']', '}':
			depth--
			if opened && depth <= 0 {
				return j + 1
			}
		case ';', '\n':
			if !opened && j > i+2 {
				return j
			}
		}
	}
	return limit
}

// responseShaped is an object that reads like a response body, for a plain
// `return {...}` outside a handler file (a service method whose result the
// controller sends as it is).
var responseShaped = regexp.MustCompile(`\b(?:message|detail|success|ok)['"]?\s*:`)

var (
	createdRe = regexp.MustCompile(`\b201\b|HttpStatus\s*\.\s*CREATED|StatusCreated|HTTP_201|status\s*\(\s*201|code\s*\(\s*201|\.created\s*\(|\bCreated(?:AtAction|AtRoute)?\s*\(`)
	routeRe   = regexp.MustCompile(`(?i)@(?:Get|Post|Put|Patch|Delete)Mapping|@(?:Get|Post|Put|Patch|Delete)\s*\(|\.(?:get|post|put|patch|delete)\s*\(\s*['"` + "`" + `/]|@\w+\.(?:get|post|put|patch|delete|route)\s*\(|\bmethods\s*=\s*\[\s*['"](?:GET|POST)|function\s+(?:GET|POST)\b|\[Http(?:Get|Post|Put|Patch|Delete)\b`)
)

// creation reports whether the response at sink is a creation's: a 201 on the
// sink's statement, or a POST route the nearest one registered above it.
func creation(raw, kv string, sink int) bool {
	lineStart := strings.LastIndexByte(kv[:sink], '\n') + 1
	if createdRe.MatchString(kv[max(0, lineStart-200):min(len(kv), sink+120)]) {
		return true
	}
	back := raw[max(0, sink-4000):sink]
	rs := routeRe.FindAllString(back, -1)
	return len(rs) > 0 && strings.Contains(strings.ToLower(rs[len(rs)-1]), "post")
}

// Name classes. A name is normalised (lower case, no _ - .) before matching.
var (
	verifierName = regexp.MustCompile(`(?:resettoken|verificationcode|verifycode|otp|otpcode|mfacode|smscode|authcode|resetlink|reseturl|magiclink|magiclinkurl|activationcode|recoverycode|recoverycodes)$`)
	storedName   = regexp.MustCompile(`(?:secret|password|passwd|pwd|privatekey|signingkey|credential|credentials|cred|apikey|secretkey|totpseed|totpsecret|internalkey|accesskey)$`)
	// notTheSecret is a stem that says the value is about the secret, not it:
	// passwordHash, secretLast4, apiKeyPrefix, isPasswordSet, suggestedSecret.
	notTheSecret = regexp.MustCompile(`hash|digest|mask|last4|lastfour|prefix|preview|hint|isset|configured|exists|present|length|expir|policy|changed|required|strength|rotat|enabled|valid|sent|url$|label|type|version|name|id$|ids$|at$|ref$|field|min|max|count|status|placeholder|error|message|msg|confirm|has|^is|show|visible|input|form|rule|suggest|generat|current|new|old|default`)
)

func normName(n string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "", "$", "").Replace(strings.ToLower(n))
}

// nameClass returns kindVerifier, kindStored or 0 for a key or accessor name.
func nameClass(n string) byte {
	k := normName(n)
	if verifierName.MatchString(k) {
		return kindVerifier
	}
	if loc := storedName.FindStringIndex(k); loc != nil {
		if k == "secret" || k == "password" || !notTheSecret.MatchString(k[:loc[0]]) {
			return kindStored
		}
	}
	return 0
}

var (
	identRe  = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	getterRe = regexp.MustCompile(`\.\s*[gG]et(\w*?(?:Secret|Password|ApiKey|APIKey|PrivateKey|SigningKey|Credential|InternalKey))\s*\(\s*\)|\.\s*(\w*(?:[sS]ecret|[pP]assword|[aA]piKey|[sS]igningKey|[iI]nternalKey))\s*\(\s*\)`)
	propRe   = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:\.|->|\?\.)\s*(secret|signingSecret|webhookSecret|clientSecret|apiSecret|password|signing_secret|webhook_secret|client_secret|Secret|SigningSecret|WebhookSecret|ClientSecret|APISecret|ApiSecret|Password|PrivateKey)\b`)
	// neutralAfter is what follows a read that makes it about the secret, not
	// the secret: a comparison, a member of it, an index, a ternary test.
	neutralAfter = regexp.MustCompile(`^\s*(?:!=|==|\.\s*\w|\[|\?)`)
	// notTheValue is a value that does not carry the secret out.
	literalValue  = regexp.MustCompile(`^(?:true|false|null|None|nil|undefined|\d+)\b|^["'{\[` + "`" + `]`)
	unlessMinted  = regexp.MustCompile(`\?\s*(?:undefined|null|None)\s*:`)
	transformedRe = regexp.MustCompile(`(?i)!=|==|\.length\b|\.slice\s*\(|\.substring\s*\(|isBlank|isEmpty|\b(?:mask|redact|hash|digest|bcrypt|encrypt|truncate|obfuscate)\w*\s*\(`)
	// callHeadOK is what may stand before a '(' that encloses a value without
	// making it an argument of an ordinary call: a constructor, a map or
	// record literal, the sink itself.
	callHeadOK = regexp.MustCompile(`(?:\bnew\s+[\w.]+(?:<[^>]*>)?|\b(?:Map\s*\.\s*(?:of|ofEntries|entry)|mapOf|hashMapOf|ok|json|send|put|addAttribute|body|jsonify|JsonResponse|JSONResponse|Response|H|dict|of|entry|map|JSON|Encode|Ok|Json|Created|array|compact|json_encode)|=>|\breturn)\s*$`)
)

// nestedCall reports whether i sits inside the argument list of an ordinary
// call (auth.login(b.password)), not a constructor, a map literal or the sink.
func nestedCall(span string, i int) bool {
	depth := 0
	for j := i - 1; j >= 0; j-- {
		switch span[j] {
		case ')', ']', '}':
			depth++
		case '[', '{':
			if depth > 0 {
				depth--
			}
		case '(':
			if depth > 0 {
				depth--
				continue
			}
			return !callHeadOK.MatchString(span[max(0, j-60):j])
		}
	}
	return false
}

// valueAfter returns the expression after a key, up to the next comma or
// closing bracket at depth 0.
func valueAfter(span string, i int) string {
	depth := 0
	limit := min(len(span), i+300)
	for j := i; j < limit; j++ {
		switch span[j] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return span[i:j]
			}
			depth--
		case ',':
			if depth == 0 {
				return span[i:j]
			}
		}
	}
	return span[i:limit]
}

// hitsIn returns the secrets carried by one response expression's span.
func hitsIn(span string) []hit {
	var out []hit
	for _, m := range identOrKey(span) {
		k, keyEnd, sep := m.name, m.end, m.sep
		cls := nameClass(k)
		if cls == 0 {
			continue
		}
		v := k // JS shorthand { resetToken }
		if sep != ',' {
			v = strings.TrimSpace(valueAfter(span, keyEnd))
		}
		if v == "" || literalValue.MatchString(v) && (cls == kindStored || !strings.HasPrefix(v, "`")) {
			continue
		}
		if cls == kindStored && (unlessMinted.MatchString(v) || transformedRe.MatchString(v)) {
			continue
		}
		if nestedCall(span, m.start) {
			continue
		}
		out = append(out, hit{at: m.start, kind: cls, name: k})
	}
	for _, m := range getterRe.FindAllStringSubmatchIndex(span, -1) {
		n := submatch(span, m, 1, 2)
		if nameClass(n) == 0 || neutralAfter.MatchString(span[m[1]:]) || nestedCall(span, m[0]) {
			continue
		}
		out = append(out, hit{at: m[0], kind: kindStored, name: strings.TrimSpace(span[m[0]+1 : m[1]])})
	}
	for _, m := range propRe.FindAllStringSubmatchIndex(span, -1) {
		recv := span[m[2]:m[3]]
		if recv == "this" || recv == "self" || !isLower(recv) {
			continue
		}
		rest := span[m[1]:]
		if strings.HasPrefix(strings.TrimLeft(rest, " \t"), "(") || neutralAfter.MatchString(rest) || nestedCall(span, m[0]) {
			continue
		}
		out = append(out, hit{at: m[0], kind: kindStored, name: span[m[2]:m[5]]})
	}
	return out
}

func submatch(s string, m []int, groups ...int) string {
	for _, g := range groups {
		if m[2*g] >= 0 {
			return s[m[2*g]:m[2*g+1]]
		}
	}
	return ""
}

func isLower(s string) bool {
	s = strings.TrimPrefix(s, "$")
	return s != "" && s[0] >= 'a' && s[0] <= 'z'
}

type keyMatch struct {
	name       string
	start, end int  // the key's text; end is where its value's separator starts
	sep        byte // ':' / '=' / ',' (JS shorthand or Map.of("k", v)) / '>' (=>) / 't' (Kotlin to)
}

// identOrKey returns each key in span: a quoted key followed by : , => or
// Kotlin `to`; a bare name followed by `:` (not ::) or a lone `=` (named
// argument, C# initializer); a JS shorthand property between { or , and , or }.
func identOrKey(span string) []keyMatch {
	var out []keyMatch
	for i := 0; i < len(span); i++ {
		c := span[i]
		var name string
		start := i
		switch {
		case c == '"' || c == '\'':
			j := strings.IndexByte(span[i+1:], c)
			if j < 0 {
				return out
			}
			name = span[i+1 : i+1+j]
			i = i + 1 + j
			if !keyString.MatchString(name) {
				continue
			}
		case c == '_' || c == '$' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
			if i > 0 && (isIdentByte(span[i-1]) || span[i-1] == '.') {
				continue
			}
			loc := identRe.FindStringIndex(span[i:])
			name = span[i : i+loc[1]]
			i += loc[1] - 1
		default:
			continue
		}
		quoted := c == '"' || c == '\''
		j := i + 1
		for j < len(span) && (span[j] == ' ' || span[j] == '\t') {
			j++
		}
		if j >= len(span) {
			break
		}
		next := span[j]
		switch {
		case next == ':' && (j+1 >= len(span) || span[j+1] != ':') && (j == 0 || span[j-1] != ':'):
			out = append(out, keyMatch{name, start, j + 1, ':'})
		case next == '=' && j+1 < len(span) && span[j+1] == '>':
			out = append(out, keyMatch{name, start, j + 2, '>'})
		case next == '=' && (j+1 >= len(span) || span[j+1] != '=') && !quoted:
			out = append(out, keyMatch{name, start, j + 1, '='})
		case quoted && next == ',':
			out = append(out, keyMatch{name, start, j + 1, ':'})
		case quoted && next == 't' && j+2 < len(span) && span[j+1] == 'o' && (span[j+2] == ' ' || span[j+2] == '\t'):
			out = append(out, keyMatch{name, start, j + 2, ':'})
		case !quoted && (next == ',' || next == '}') && prevIs(span, start, '{', ','):
			out = append(out, keyMatch{name, start, j, ','})
		}
	}
	return out
}

func isIdentByte(b byte) bool {
	return b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z'
}

func prevIs(s string, i int, bs ...byte) bool {
	i--
	for i >= 0 && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i--
	}
	if i < 0 {
		return false
	}
	for _, b := range bs {
		if s[i] == b {
			return true
		}
	}
	return false
}
