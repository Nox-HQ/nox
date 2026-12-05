package appconfig

import (
	"bytes"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/source"
)

// RuleSessionLifetime (APPCFG-014) reports a session or token lifetime written
// into the source or configuration that is longer than the re-authentication
// limit (CWE-613, Insufficient Session Expiration).
//
// THE PROPOSITION. NIST SP 800-63B rev 4 sets, for authenticator assurance
// level 2 (AAL2), two limits: the subscriber is re-authenticated at least once
// every 24 hours, and after at most 1 hour of inactivity. A configuration or
// constant that states a session's lifetime above those limits keeps a stolen
// session cookie or token usable for longer than the standard allows. Two
// kinds are read:
//
//   - idle: the session ends after a period with no activity. More than 1 hour
//     is reported.
//   - absolute: the session or token ends a fixed time after it was issued.
//     More than 24 hours is reported.
//
// Exactly 1 hour idle and exactly 24 hours absolute are not reported, and no
// other threshold is used. The reading is of what the code states; nothing is
// inferred about the application, so a lifetime that is longer than the limit
// by design (a deliberate remember-me cookie, a refresh token) is excluded by
// name, not judged.
//
// WHAT IS READ.
//
//   - Configuration files. Spring Boot application*.yml|yaml|properties:
//     server.servlet.session.timeout, server.reactive.session.timeout,
//     spring.session.timeout (and any <prefix>.session.timeout; idle), in the
//     Spring duration syntax (30m, 12h, 30d, PT12H, a bare number is seconds,
//     ${ENV:default} is the default); server.servlet.session.cookie.max-age and
//     other session cookie max-age keys (absolute). Sa-Token: timeout
//     (absolute, seconds, -1 is reported as unbounded) and active-timeout /
//     activity-timeout (idle, -1 is disabled and not reported). JWT lifetime
//     keys: expiration, expiration-time, expire(s), expires-in, ttl,
//     token-validity, access-token-validity and the same with a unit suffix
//     (-seconds, -in-seconds, -ms, -millis, -minutes, -hours, -days), either
//     under a jwt, token or auth parent or with a jwt-, token-, auth- or
//     session- prefix; and session-ttl-minutes, session-token-ttl-minutes,
//     token-ttl-minutes (absolute). php.ini session.gc_maxlifetime (idle,
//     seconds).
//   - Settings in code. Django SESSION_COOKIE_AGE in a settings module (seconds)
//     and Flask PERMANENT_SESSION_LIFETIME (timedelta or seconds); Express
//     express-session and cookie-session maxAge (milliseconds) in an options
//     object passed to session( or cookieSession(; Rails session_store ...
//     expire_after:; ASP.NET Core ExpireTimeSpan (absolute, or idle when
//     SlidingExpiration = true is set in the same block) and session
//     IdleTimeout (idle); PHP ini_set('session.gc_maxlifetime', N) (idle) and
//     Laravel config/session.php 'lifetime' (minutes, idle); Go gorilla/sessions
//     Options{MaxAge: N} (seconds) and scs Lifetime (absolute) / IdleTimeout
//     (idle).
//   - Named constants in every supported language (Java, Kotlin, JS/TS,
//     Python, Go, C#, PHP, Ruby): a name that says it is a session, sign-in,
//     login, auth, token, JWT or cookie lifetime (a topic word and a duration
//     word such as TTL, TIMEOUT, MAX_AGE, LIFETIME, VALIDITY, DURATION, EXPIRY,
//     WINDOW, AGE, DAYS, HOURS, MS, SECONDS) assigned a duration: Duration.ofDays
//     and the other Duration.of*, TimeSpan.From*, TimeUnit.X.to*, timedelta(...),
//     N.days (Ruby, Kotlin), N * time.Hour (Go), or a number or product whose
//     unit comes from the name's last word (_MS/Ms/MILLIS, _SECONDS/_SECS,
//     _MINUTES/_MIN, _HOURS, _DAYS), from MAX_AGE (seconds) or from a trailing
//     `* 1000` (milliseconds). Absolute.
//   - A session cookie set with a long max age: Python set_cookie('session' |
//     'sessionid' | 'token' | 'auth...', max_age=N) in seconds, and Express
//     res.cookie(name, value, { maxAge: N }) in milliseconds, where the name
//     contains session, sid, token, auth or jwt.
//
// COUNTEREXAMPLES, each with a test:
//
//   - a 30 minute idle timeout; exactly 1 hour idle; exactly 24 hours absolute;
//     8 hours absolute;
//   - a timeout under a connection or I/O parent (datasource, hikari, redis,
//     http, client, feign, connect, read, mail, lock, cache) is not a session;
//   - a commented-out line;
//   - refresh tokens (REFRESH_TOKEN_TTL_DAYS) and remember-me cookies
//     (REMEMBER_ME_DAYS) are long-lived by design, and invitation, password
//     reset, verification, confirmation, OTP, API key, cache, rate, lock,
//     attempt, retry, CSRF, nonce, state, preview, download, upload, export and
//     share lifetimes are not sessions;
//   - a constant whose unit cannot be determined (SESSION_TIMEOUT = 30, or a
//     product with no unit) is not reported: 30 could be seconds or days;
//   - a bare number under a unit-less JWT key that is a whole number of hours
//     of milliseconds (86400000, 3600000) is ambiguous (86 400 000 seconds is
//     1000 days, 86 400 000 milliseconds is 24 hours) and is not reported;
//   - Sa-Token active-timeout: -1 (idle check disabled);
//   - test, spec, fixture, example, mock, seed, story, documentation, vendored,
//     built and minified files, and configuration named for development,
//     local use, tests or CI.
//
// WHERE IT IS REPORTED: the line holding the value. Metadata: cwe, language
// (or format for a configuration file), kind (idle or absolute), configured
// (the value as written) and hours (the lifetime in hours, or "unbounded").
//
// KNOWN FALSE NEGATIVES: a framework default that the code never states (Django's
// SESSION_COOKIE_AGE defaults to two weeks, Sa-Token's timeout to 30 days, Spring
// Boot's session timeout is 30 minutes) is not reported, since nothing in the
// code says it; options passed through a variable rather than an object literal
// at the call; a value assembled from other names; a duration spread over
// several lines.
const RuleSessionLifetime = "APPCFG-014"

var sessionLifetimeRules = []rule{{
	id: RuleSessionLifetime, cwe: "CWE-613", severity: findings.SeverityLow,
	confidence:  findings.ConfidenceMedium,
	message:     "Session or token lifetime is beyond the re-authentication limit",
	description: "A session or token lifetime written in configuration or code exceeds the NIST SP 800-63B rev 4 AAL2 re-authentication limits: an idle (inactivity) timeout above 1 hour, or an absolute session or token lifetime above 24 hours (Spring session timeout, Sa-Token, JWT expiration, Django SESSION_COOKIE_AGE, Flask PERMANENT_SESSION_LIFETIME, express-session maxAge, Rails expire_after, ASP.NET Core ExpireTimeSpan/IdleTimeout, PHP session.gc_maxlifetime, Laravel session lifetime, gorilla/sessions MaxAge, scs, session constants, session cookies)",
	remediation: "Set an idle timeout of at most 1 hour (15 to 30 minutes for sensitive applications) and require re-authentication at least every 24 hours (NIST SP 800-63B rev 4 section 2.2.3, AAL2; OWASP ASVS V3.3). Keep long-lived convenience in a separate, revocable remember-me cookie or refresh token rather than in the session or access token.",
	tags:        []string{"session", "authentication", "configuration", "owasp-a07"},
	references: []string{
		"https://pages.nist.gov/800-63-4/sp800-63b.html",
		"https://owasp.org/www-project-application-security-verification-standard/",
	},
}}

// Limits in milliseconds, from NIST SP 800-63B rev 4 AAL2.
const (
	idleLimitMs     = 60 * 60 * 1000
	absoluteLimitMs = 24 * 60 * 60 * 1000

	msSecond = 1000.0
	msMinute = 60 * msSecond
	msHour   = 60 * msMinute
	msDay    = 24 * msHour
)

const (
	kindIdle     = "idle"
	kindAbsolute = "absolute"
)

// lifetime is one lifetime found in a file.
type lifetime struct {
	off        int // an offset on the line holding the value
	kind       string
	configured string
	ms         float64
	unbounded  bool
	where      string // language or configuration format
	config     bool
}

// exceeds reports whether the lifetime is above the limit for its kind.
func (l lifetime) exceeds() bool {
	if l.unbounded {
		return true
	}
	limit := int64(absoluteLimitMs)
	if l.kind == kindIdle {
		limit = idleLimitMs
	}
	return int64(math.Round(l.ms)) > limit
}

// hours is the lifetime in hours without float noise.
func (l lifetime) hours() string {
	if l.unbounded {
		return "unbounded"
	}
	return strconv.FormatFloat(math.Round(l.ms/msHour*1e4)/1e4, 'f', -1, 64)
}

func (l lifetime) finding(path string, content []byte) findings.Finding {
	r := sessionLifetimeRules[0]
	line := lexctx.LineForOffset(content, l.off)
	limitTxt := "24 hours"
	if l.kind == kindIdle {
		limitTxt = "1 hour"
	}
	var msg string
	if l.unbounded {
		msg = fmt.Sprintf("Session or token never expires (%s): the %s limit for re-authentication is %s (NIST SP 800-63B rev 4, AAL2)", l.configured, l.kind, limitTxt)
	} else {
		msg = fmt.Sprintf("Session or token %s lifetime of %s hours (%s) is beyond the %s limit for re-authentication (NIST SP 800-63B rev 4, AAL2)", l.kind, l.hours(), l.configured, limitTxt)
	}
	key := "language"
	if l.config {
		key = "format"
	}
	return findings.Finding{
		RuleID:     r.id,
		Severity:   r.severity,
		Confidence: r.conf(),
		Message:    msg,
		Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata: map[string]string{
			"cwe": r.cwe, key: l.where, "kind": l.kind, "configured": l.configured, "hours": l.hours(),
		},
	}
}

// sessionConfigKind is how a file is read for APPCFG-014.
type sessionFileKind int

const (
	sessNone sessionFileKind = iota
	sessYAML
	sessProps
	sessINI
	sessCode
)

// sessionFile decides whether and how a file is read, and in which language.
func sessionFile(path string) (sessionFileKind, lexctx.Lang) {
	base := strings.ToLower(filepath.Base(filepath.ToSlash(path)))
	ext := filepath.Ext(base)
	switch {
	case ext == ".yml" || ext == ".yaml":
		return sessYAML, lexctx.LangUnknown
	case ext == ".properties":
		return sessProps, lexctx.LangUnknown
	case ext == ".ini" || strings.HasPrefix(base, "php.ini"):
		return sessINI, lexctx.LangUnknown
	}
	if lang, ok := langByExt[ext]; ok {
		return sessCode, lang
	}
	if lang, ok := plainHTTPExtraExt[ext]; ok {
		return sessCode, lang
	}
	return sessNone, lexctx.LangUnknown
}

// scanSessionLifetime reports the session lifetimes above the limit in one
// file.
func scanSessionLifetime(path string, content []byte) []findings.Finding {
	kind, lang := sessionFile(path)
	if kind == sessNone || len(content) > maxPlainHTTPFile || plainHTTPSkipPath(path) || source.IsGenerated(content) {
		return nil
	}
	var found []lifetime
	switch kind {
	case sessYAML, sessProps, sessINI:
		stem := strings.TrimSuffix(strings.ToLower(filepath.Base(filepath.ToSlash(path))), filepath.Ext(path))
		if devConfigRe.MatchString(stem) {
			return nil
		}
		found = scanConfigLifetimes(path, kind, content)
	case sessCode:
		if minifiedContent(content) {
			return nil
		}
		found = scanCodeLifetimes(path, lang, content)
	}
	var out []findings.Finding
	seen := map[int]bool{}
	for _, l := range found {
		if !l.exceeds() {
			continue
		}
		f := l.finding(path, content)
		if seen[f.Location.StartLine] {
			continue
		}
		seen[f.Location.StartLine] = true
		out = append(out, f)
	}
	return out
}

// ---- durations --------------------------------------------------------------

var (
	isoDurationRe    = regexp.MustCompile(`^[+]?[Pp](?:(\d+(?:\.\d+)?)[Dd])?(?:[Tt](?:(\d+(?:\.\d+)?)[Hh])?(?:(\d+(?:\.\d+)?)[Mm])?(?:(\d+(?:\.\d+)?)[Ss])?)?$`)
	simpleDurationRe = regexp.MustCompile(`^([+-]?\d+(?:\.\d+)?)\s*(ns|us|ms|s|m|h|d)?$`)
	envDefaultRe     = regexp.MustCompile(`^\$\{[^:}]+:([^}]*)\}$`)
)

// cleanValue strips quotes and resolves ${NAME:default} to its default; a
// reference with no default has no value.
func cleanValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		v = strings.TrimSpace(v[1 : len(v)-1])
	}
	if m := envDefaultRe.FindStringSubmatch(v); m != nil {
		return cleanValue(m[1])
	}
	if strings.ContainsAny(v, "${") {
		return ""
	}
	return v
}

// parseConfigDuration reads a Spring-style duration. A number with no unit is
// in bareUnit milliseconds (bare is false when the value carried its unit).
func parseConfigDuration(v string, bareUnit float64) (ms float64, bare, ok bool) {
	if m := isoDurationRe.FindStringSubmatch(v); len(m) == 5 && (m[1] != "" || m[2] != "" || m[3] != "" || m[4] != "") {
		var total float64
		for i, unit := range []float64{msDay, msHour, msMinute, msSecond} {
			if m[i+1] != "" {
				n, err := strconv.ParseFloat(m[i+1], 64)
				if err != nil {
					return 0, false, false
				}
				total += n * unit
			}
		}
		return total, false, true
	}
	m := simpleDurationRe.FindStringSubmatch(v)
	if m == nil {
		return 0, false, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil || n < 0 {
		return 0, false, false
	}
	switch strings.ToLower(m[2]) {
	case "":
		return n * bareUnit, true, true
	case "ns":
		return n / 1e6, false, true
	case "us":
		return n / 1e3, false, true
	case "ms":
		return n, false, true
	case "s":
		return n * msSecond, false, true
	case "m":
		return n * msMinute, false, true
	case "h":
		return n * msHour, false, true
	default:
		return n * msDay, false, true
	}
}

// ---- configuration files ----------------------------------------------------

// cfgEntry is one key with a value in a YAML or properties file.
type cfgEntry struct {
	path  []string // normalised key segments from the root
	value string
	off   int
}

// normKey turns a configuration key into its kebab-case form, so that
// tokenValidityInSeconds, token_validity_in_seconds and TOKEN_VALIDITY_IN_SECONDS
// are one key.
func normKey(s string) string {
	s = strings.Trim(strings.TrimSpace(s), `"'`)
	if i := strings.IndexByte(s, '['); i >= 0 {
		s = s[:i]
	}
	if s == strings.ToUpper(s) {
		return strings.ToLower(strings.ReplaceAll(s, "_", "-"))
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' && i > 0 && (s[i-1] >= 'a' && s[i-1] <= 'z' || s[i-1] >= '0' && s[i-1] <= '9') {
			b.WriteByte('-')
		}
		b.WriteByte(c)
	}
	return strings.ToLower(strings.ReplaceAll(b.String(), "_", "-"))
}

func normPath(key string) []string {
	var out []string
	for _, seg := range strings.Split(key, ".") {
		if seg = normKey(seg); seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

var yamlKeyRe = regexp.MustCompile(`^("[^"]+"|'[^']+'|[^\s"'#:{\[\-][^:]*?|-[^\s:][^:]*?)\s*:(?:\s+(.*?))?\s*$`)

// yamlStripComment drops a trailing # comment that is outside quotes.
func yamlStripComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t'):
			return s[:i]
		}
	}
	return s
}

// yamlEntries returns every scalar key of a YAML document with its full path.
func yamlEntries(content []byte) []cfgEntry {
	type frame struct {
		indent int
		segs   []string
	}
	var stack []frame
	var out []cfgEntry
	off := 0
	for _, raw := range strings.SplitAfter(string(content), "\n") {
		lineOff := off
		off += len(raw)
		line := strings.TrimRight(yamlStripComment(strings.TrimRight(raw, "\r\n")), " \t")
		trim := strings.TrimLeft(line, " \t")
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "---") || strings.HasPrefix(trim, "...") {
			stack = stack[:0]
			continue
		}
		indent := len(line) - len(trim)
		for strings.HasPrefix(trim, "- ") {
			trim = strings.TrimLeft(trim[2:], " ")
			indent += 2
		}
		m := yamlKeyRe.FindStringSubmatch(trim)
		if m == nil {
			continue
		}
		segs := normPath(m[1])
		if len(segs) == 0 {
			continue
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		var path []string
		for _, f := range stack {
			path = append(path, f.segs...)
		}
		path = append(path, segs...)
		stack = append(stack, frame{indent, segs})
		if v := m[2]; v != "" && v != "|" && v != ">" && !strings.HasPrefix(v, "&") {
			out = append(out, cfgEntry{path: path, value: v, off: lineOff})
		}
	}
	return out
}

// propsEntries returns every key=value line of a properties file (or INI file,
// where comments also start with ;).
func propsEntries(content []byte, ini bool) []cfgEntry {
	var out []cfgEntry
	off := 0
	for _, raw := range strings.SplitAfter(string(content), "\n") {
		lineOff := off
		off += len(raw)
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == '!' || ini && line[0] == ';' || line[0] == '[' {
			continue
		}
		var i int
		if ini {
			i = strings.IndexByte(line, '=')
		} else {
			i = strings.IndexAny(line, "=: \t")
		}
		if i < 0 {
			continue
		}
		key := line[:i]
		val := strings.TrimSpace(line[i+1:])
		if !ini {
			val = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line[i:]), "=:"))
		}
		if ini {
			if j := strings.Index(val, " ;"); j >= 0 {
				val = val[:j]
			}
		}
		if path := normPath(key); len(path) > 0 && val != "" {
			out = append(out, cfgEntry{path: path, value: val, off: lineOff})
		}
	}
	return out
}

// Words that name something other than a session: a remember-me cookie and a
// refresh token are long-lived by design, and the rest are single-purpose
// links and counters.
var (
	lifetimeExcludedPrefix = []string{"INVITE", "RESET", "VERIF", "CONFIRM", "OTP", "APIKEY", "CACHE", "LOCK", "ATTEMPT", "RETRY", "CSRF", "NONCE", "PREVIEW", "DOWNLOAD", "UPLOAD", "EXPORT", "SHARE", "REFRESH", "REMEMBER", "RATELIMIT"}
	lifetimeExcludedExact  = map[string]bool{"RATE": true, "RATES": true, "STATE": true, "STATES": true}
	// A parent that makes a timeout a connection or I/O setting.
	connectionParents = map[string]bool{"datasource": true, "hikari": true, "redis": true, "jedis": true, "lettuce": true, "http": true, "client": true, "feign": true, "connect": true, "connection": true, "connections": true, "read": true, "mail": true, "lock": true, "cache": true}
)

// nameTokens splits an identifier or key into upper-case words: SESSION_TTL_MS,
// sessionTtlMs and session-ttl-ms are SESSION TTL MS.
func nameTokens(name string) []string {
	var toks []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			toks = append(toks, strings.ToUpper(string(cur)))
			cur = cur[:0]
		}
	}
	isUp := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLow := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isUp(c) && !isLow(c) {
			flush()
			continue
		}
		if isUp(c) && len(cur) > 0 {
			prev := cur[len(cur)-1]
			if isLow(prev) || isUp(prev) && i+1 < len(name) && name[i+1] >= 'a' && name[i+1] <= 'z' {
				flush()
			}
		}
		cur = append(cur, c)
	}
	flush()
	return toks
}

// excludedLifetimeName reports a name that is not a session lifetime.
func excludedLifetimeName(toks []string) bool {
	for i, t := range toks {
		if lifetimeExcludedExact[t] {
			return true
		}
		for _, p := range lifetimeExcludedPrefix {
			if strings.HasPrefix(t, p) {
				return true
			}
		}
		if t == "API" && i+1 < len(toks) && toks[i+1] == "KEY" {
			return true
		}
	}
	return false
}

func underConnection(ancestors []string) bool {
	for _, a := range ancestors {
		for _, t := range strings.Split(a, "-") {
			if connectionParents[t] {
				return true
			}
		}
	}
	return false
}

func hasSegment(path []string, names ...string) bool {
	for _, p := range path {
		for _, n := range names {
			if p == n {
				return true
			}
		}
	}
	return false
}

var (
	unitSuffixRe = regexp.MustCompile(`-(?:in-)?(seconds|secs|ms|millis|milliseconds|minutes|mins|hours|days)$`)
	// A JWT or session lifetime key, after its prefix and before its unit.
	jwtKeyRe = regexp.MustCompile(`^(?:(jwt|token|auth|access-token|access|session-token|session)-)?(?:expiration(?:-time)?|expires?(?:-in)?|expiry(?:-time)?|ttl|(?:token-)?validity)(?:-(?:in-)?(?:seconds|secs|ms|millis|milliseconds|minutes|mins|hours|days))?$`)
)

func unitOfSuffix(s string) float64 {
	switch s {
	case "seconds", "secs":
		return msSecond
	case "ms", "millis", "milliseconds":
		return 1
	case "minutes", "mins":
		return msMinute
	case "hours":
		return msHour
	case "days":
		return msDay
	}
	return 0
}

// configLifetime says what a key is: its kind, the unit of a bare number, and
// whether the key states that unit.
type configLifetime struct {
	kind      string
	bareUnit  float64
	unitKnown bool // the key names its unit, or the unit is the setting's documented one
	saToken   bool
}

// classifyConfigKey decides whether the key at path holds a session lifetime.
func classifyConfigKey(path []string, file string) (configLifetime, bool) {
	if len(path) == 0 {
		return configLifetime{}, false
	}
	last, ancestors := path[len(path)-1], path[:len(path)-1]
	for _, seg := range path {
		if excludedLifetimeName(nameTokens(seg)) {
			return configLifetime{}, false
		}
	}
	// Sa-Token: under a sa-token key, or at the root of a sa-token*.yml file.
	saFile := strings.HasPrefix(file, "sa-token")
	if (hasSegment(ancestors, "sa-token") || saFile && len(ancestors) == 0) && !underConnection(ancestors) {
		switch last {
		case "timeout":
			return configLifetime{kind: kindAbsolute, bareUnit: msSecond, unitKnown: true, saToken: true}, true
		case "active-timeout", "activity-timeout":
			return configLifetime{kind: kindIdle, bareUnit: msSecond, unitKnown: true, saToken: true}, true
		}
	}
	if underConnection(ancestors) {
		return configLifetime{}, false
	}
	// <anything>.session.timeout is Spring's idle timeout.
	if last == "timeout" && len(ancestors) > 0 && ancestors[len(ancestors)-1] == "session" {
		return configLifetime{kind: kindIdle, bareUnit: msSecond, unitKnown: true}, true
	}
	// A session cookie's max age.
	if hasSegment(path, "session") || strings.HasPrefix(last, "session-") {
		if last == "max-age" && len(ancestors) > 0 && ancestors[len(ancestors)-1] == "cookie" || last == "cookie-max-age" || last == "session-cookie-max-age" {
			return configLifetime{kind: kindAbsolute, bareUnit: msSecond, unitKnown: true}, true
		}
	}
	// JWT and token lifetimes.
	if m := jwtKeyRe.FindStringSubmatch(last); m != nil {
		prefixed := m[1] != ""
		parent := false
		for _, a := range ancestors {
			if a == "jwt" || a == "jwts" || a == "token" || a == "tokens" || a == "auth" || a == "authentication" || a == "access-token" ||
				strings.HasPrefix(a, "jwt-") || strings.HasPrefix(a, "token-") || strings.HasPrefix(a, "auth-") {
				parent = true
			}
		}
		if strings.Contains(last, "token-validity") {
			prefixed = true
		}
		if prefixed || parent {
			cl := configLifetime{kind: kindAbsolute, bareUnit: msSecond}
			if u := unitSuffixRe.FindStringSubmatch(last); u != nil {
				cl.bareUnit, cl.unitKnown = unitOfSuffix(u[1]), true
			}
			return cl, true
		}
	}
	return configLifetime{}, false
}

// scanConfigLifetimes reads a YAML, properties or INI file.
func scanConfigLifetimes(path string, kind sessionFileKind, content []byte) []lifetime {
	file := strings.ToLower(filepath.Base(filepath.ToSlash(path)))
	var entries []cfgEntry
	where := "properties"
	switch kind {
	case sessYAML:
		entries, where = yamlEntries(content), "yaml"
	case sessProps:
		entries = propsEntries(content, false)
	case sessINI:
		if !bytes.Contains(content, []byte("session.gc_maxlifetime")) {
			return nil
		}
		entries, where = propsEntries(content, true), "ini"
	}
	var out []lifetime
	for _, e := range entries {
		if kind == sessINI {
			if strings.Join(e.path, ".") != "session.gc-maxlifetime" && strings.Join(e.path, ".") != "session.gc-max-lifetime" {
				continue
			}
			v := cleanValue(e.value)
			if ms, _, ok := parseConfigDuration(v, msSecond); ok {
				out = append(out, lifetime{off: e.off, kind: kindIdle, configured: v, ms: ms, where: where, config: true})
			}
			continue
		}
		cl, ok := classifyConfigKey(e.path, file)
		if !ok {
			continue
		}
		v := cleanValue(e.value)
		if v == "" {
			continue
		}
		if cl.saToken && v == "-1" {
			if cl.kind == kindAbsolute {
				out = append(out, lifetime{off: e.off, kind: kindAbsolute, configured: v, unbounded: true, where: where, config: true})
			}
			continue
		}
		ms, bare, ok := parseConfigDuration(v, cl.bareUnit)
		if !ok {
			continue
		}
		if bare && !cl.unitKnown && ambiguousMilliseconds(v) {
			continue
		}
		out = append(out, lifetime{off: e.off, kind: cl.kind, configured: v, ms: ms, where: where, config: true})
	}
	return out
}

// ambiguousMilliseconds reports a bare number that is a whole number of hours
// of milliseconds, up to 24 hours (3600000, 86400000): read as seconds it is a
// span of months, read as milliseconds it is an ordinary session, and the key
// does not say which.
func ambiguousMilliseconds(v string) bool {
	n, err := strconv.ParseInt(v, 10, 64)
	return err == nil && n >= 3600000 && n <= 86400000 && n%3600000 == 0
}
