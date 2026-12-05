package appconfig

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// Settings and constants in code, for APPCFG-014 (see RuleSessionLifetime).

var (
	csL  = []lexctx.Lang{lexctx.LangCSharp}
	phpL = []lexctx.Lang{lexctx.LangPHP}
	rbL  = []lexctx.Lang{lexctx.LangRuby}
	// allCode is every language a session constant is read in.
	allCode = []lexctx.Lang{lexctx.LangJava, lexctx.LangKotlin, lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangGo, lexctx.LangCSharp, lexctx.LangPHP, lexctx.LangRuby}
)

// rhsPat is the value of an assignment or argument: up to a comma, semicolon,
// closing brace or line end, with parenthesised groups (two deep) kept whole.
const rhsPat = `(?P<v>(?:[^,;\n(){}]|\((?:[^()\n]|\([^()\n]*\))*\))+)`

// sessionPattern is one way a lifetime setting is written in code. The value
// is the group named v and a cookie's name the group named n.
type sessionPattern struct {
	langs []lexctx.Lang
	// need is a literal ("a|b": one of them) the file must contain.
	need string
	re   *regexp.Regexp
	kind string
	// bare is the unit, in milliseconds, of a number written with no unit;
	// zero means a number alone is not a duration (the unit must be symbolic).
	bare   float64
	fileOK func(path string, content []byte) bool
	// kindAt, when set, decides the kind from the code around the match.
	kindAt func(masked []byte, off int) string
	// nameOK, when set, decides on a cookie's name.
	nameOK func(name string) bool
}

func fileHas(words ...string) func(string, []byte) bool {
	return func(_ string, c []byte) bool {
		for _, w := range words {
			if bytes.Contains(c, []byte(w)) {
				return true
			}
		}
		return false
	}
}

func sessionCookieName(name string) bool {
	n := strings.ToLower(name)
	toks := nameTokens(name)
	if excludedLifetimeName(toks) {
		return false
	}
	for _, w := range []string{"session", "sid", "token", "auth", "jwt"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

func laravelSessionConfig(path string, _ []byte) bool {
	return strings.HasSuffix(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "config/session.php")
}

// slidingBlock is the ASP.NET cookie options block: with SlidingExpiration
// the expiry restarts on activity, so ExpireTimeSpan is an idle timeout.
var slidingRe = regexp.MustCompile(`\bSlidingExpiration\s*=\s*true\b`)

func slidingKind(masked []byte, off int) string {
	depth := 0
	start := -1
	for i := off - 1; i >= 0 && start < 0; i-- {
		switch masked[i] {
		case '}':
			depth++
		case '{':
			if depth == 0 {
				start = i
			} else {
				depth--
			}
		}
	}
	if start < 0 {
		return kindAbsolute
	}
	depth = 0
	end := len(masked)
	for i := start; i < len(masked); i++ {
		if masked[i] == '{' {
			depth++
		} else if masked[i] == '}' {
			depth--
			if depth == 0 {
				end = i
				break
			}
		}
	}
	if slidingRe.Match(masked[start:end]) {
		return kindIdle
	}
	return kindAbsolute
}

var sessionPatterns = []sessionPattern{
	// Django settings module.
	{langs: py, need: "SESSION_COOKIE_AGE", re: regexp.MustCompile(`(?m)^SESSION_COOKIE_AGE\s*=\s*` + rhsPat), kind: kindAbsolute, bare: msSecond,
		fileOK: func(p string, _ []byte) bool { return isDjangoSettings(p) }},
	// Flask.
	{langs: py, need: "ermanent_session_lifetime|PERMANENT_SESSION_LIFETIME", re: regexp.MustCompile(`(?:\bPERMANENT_SESSION_LIFETIME['"]?\s*\]?\s*[:=]|\.permanent_session_lifetime\s*=)\s*` + rhsPat), kind: kindAbsolute, bare: msSecond},
	// Express: express-session and cookie-session options.
	{langs: js, need: "maxAge", re: regexp.MustCompile(`(?s)\b(?:session|cookieSession)\s*\(\s*\{[^;]{0,600}?\bmaxAge\s*:\s*` + rhsPat), kind: kindAbsolute, bare: 1},
	// A session cookie set with a long max age.
	{langs: js, need: "maxAge", re: regexp.MustCompile(`(?s)\.cookie\(\s*['"](?P<n>[^'"]+)['"]\s*,[^;]{0,300}?\bmaxAge\s*:\s*` + rhsPat), kind: kindAbsolute, bare: 1, nameOK: sessionCookieName},
	{langs: py, need: "max_age", re: regexp.MustCompile(`(?s)\.set_cookie\(\s*(?:key\s*=\s*)?['"](?P<n>[^'"]+)['"](?:[^()]|\([^()]*\)){0,300}?\bmax_age\s*=\s*` + rhsPat), kind: kindAbsolute, bare: msSecond, nameOK: sessionCookieName},
	// Rails.
	{langs: rbL, need: "expire_after", re: regexp.MustCompile(`\bsession_store\b[^\n]*?\bexpire_after\s*:\s*` + rhsPat), kind: kindAbsolute, bare: msSecond},
	// ASP.NET Core.
	{langs: csL, need: "ExpireTimeSpan", re: regexp.MustCompile(`\bExpireTimeSpan\s*=\s*` + rhsPat), kind: kindAbsolute, kindAt: slidingKind, fileOK: fileHas("Cookie")},
	{langs: csL, need: "IdleTimeout", re: regexp.MustCompile(`\bIdleTimeout\s*=\s*` + rhsPat), kind: kindIdle, fileOK: fileHas("Session")},
	// PHP.
	{langs: phpL, need: "gc_maxlifetime", re: regexp.MustCompile(`\bini_set\(\s*['"]session\.gc_maxlifetime['"]\s*,\s*` + rhsPat), kind: kindIdle, bare: msSecond},
	{langs: phpL, need: "lifetime", re: regexp.MustCompile(`['"]lifetime['"]\s*=>\s*` + rhsPat), kind: kindIdle, bare: msMinute, fileOK: laravelSessionConfig},
	// Go: gorilla/sessions and scs.
	{langs: goL, need: "MaxAge", re: regexp.MustCompile(`(?s)\bOptions\s*\{[^}]{0,300}?\bMaxAge\s*:\s*` + rhsPat), kind: kindAbsolute, bare: msSecond, fileOK: fileHas("sessions")},
	{langs: goL, need: "MaxAge", re: regexp.MustCompile(`\.Options\.MaxAge\s*=\s*` + rhsPat), kind: kindAbsolute, bare: msSecond, fileOK: fileHas("sessions")},
	{langs: goL, need: "Lifetime", re: regexp.MustCompile(`\.Lifetime\s*=\s*` + rhsPat), kind: kindAbsolute, fileOK: fileHas("scs")},
	{langs: goL, need: "IdleTimeout", re: regexp.MustCompile(`\.IdleTimeout\s*=\s*` + rhsPat), kind: kindIdle, fileOK: fileHas("scs")},
}

// scanCodeLifetimes reads the settings and constants of one source file.
func scanCodeLifetimes(path string, lang lexctx.Lang, content []byte) []lifetime {
	var masked []byte
	mask := func() []byte {
		if masked == nil {
			masked = lexctx.MaskNonCode(lang, content)
		}
		return masked
	}
	var out []lifetime
	for _, p := range sessionPatterns {
		if !slices.Contains(p.langs, lang) || !containsAny(content, p.need) || (p.fileOK != nil && !p.fileOK(path, content)) {
			continue
		}
		vi, ni := p.re.SubexpIndex("v"), p.re.SubexpIndex("n")
		for _, loc := range p.re.FindAllSubmatchIndex(content, -1) {
			vs, ve := loc[2*vi], loc[2*vi+1]
			if vs < 0 || content[vs] == '=' || mask()[vs] != content[vs] {
				continue // empty, a comparison, or inside a comment or string
			}
			if p.nameOK != nil && (ni < 0 || loc[2*ni] < 0 || !p.nameOK(string(content[loc[2*ni]:loc[2*ni+1]]))) {
				continue
			}
			rhs := strings.TrimSpace(string(content[vs:ve]))
			ms, ok := evalDuration(rhs, p.bare)
			if !ok {
				continue
			}
			kind := p.kind
			if p.kindAt != nil {
				kind = p.kindAt(mask(), vs)
			}
			out = append(out, lifetime{off: vs, kind: kind, configured: rhs, ms: ms, where: lang.String()})
		}
	}
	return append(out, scanLifetimeConstants(lang, content, mask())...)
}

// ---- named constants --------------------------------------------------------

var (
	// A name assigned a value on one line: `NAME = v`, `name := v`, a typed
	// `val name: Long = v`. Group 1 is the name and group 2 the rest of the line.
	constAssignRe = regexp.MustCompile(`(?:^|[^\w.])\$?([A-Za-z_]\w*)\s*(?::\s*[\w.<>?\[\]]+\s*)?(?::=|=)\s*([^=\n].*)$`)
	phpDefineRe   = regexp.MustCompile(`\bdefine\(\s*['"](\w+)['"]\s*,\s*([^;\n]+)`)
	topicWords    = [][]byte{[]byte("session"), []byte("login"), []byte("signin"), []byte("sign_in"), []byte("sign-in"), []byte("auth"), []byte("token"), []byte("cookie"), []byte("jwt")}
)

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// lifetimeTopic reports a name that says a session, login or token.
func lifetimeTopic(toks []string) bool {
	for i, t := range toks {
		switch t {
		case "SESSION", "SESSIONS", "LOGIN", "SIGNIN", "AUTH", "AUTHENTICATION", "TOKEN", "TOKENS", "COOKIE", "COOKIES", "JWT":
			return true
		case "SIGN":
			if i+1 < len(toks) && toks[i+1] == "IN" {
				return true
			}
		}
	}
	return false
}

var durationWords = map[string]bool{"TTL": true, "TIMEOUT": true, "LIFETIME": true, "VALIDITY": true, "DURATION": true, "WINDOW": true, "AGE": true,
	"DAYS": true, "HOURS": true, "MS": true, "SECONDS": true, "SECS": true, "MINUTES": true, "MINS": true, "MILLIS": true, "MILLISECONDS": true}

func lifetimeDurationWord(toks []string) bool {
	for _, t := range toks {
		if durationWords[t] || strings.HasPrefix(t, "EXPIR") {
			return true
		}
	}
	return false
}

// nameUnit is the unit, in milliseconds, a name ends in; weak is true for
// MAX_AGE, which names seconds only when nothing else says.
func nameUnit(toks []string) (unit float64, weak bool) {
	if len(toks) == 0 {
		return 0, false
	}
	switch toks[len(toks)-1] {
	case "MS", "MILLIS", "MILLISECONDS":
		return 1, false
	case "SEC", "SECS", "SECONDS":
		return msSecond, false
	case "MIN", "MINS", "MINUTES":
		return msMinute, false
	case "HOUR", "HOURS":
		return msHour, false
	case "DAY", "DAYS":
		return msDay, false
	case "AGE":
		if len(toks) > 1 && toks[len(toks)-2] == "MAX" {
			return msSecond, true
		}
	}
	return 0, false
}

func scanLifetimeConstants(lang lexctx.Lang, content, masked []byte) []lifetime {
	lower := asciiLower(content)
	topic := false
	for _, w := range topicWords {
		if bytes.Contains(lower, w) {
			topic = true
			break
		}
	}
	if !topic || !slices.Contains(allCode, lang) {
		return nil
	}
	var out []lifetime
	for ls := 0; ls < len(content); {
		le := bytes.IndexByte(content[ls:], '\n')
		if le < 0 {
			le = len(content)
		} else {
			le += ls
		}
		line, ll := content[ls:le], lower[ls:le]
		start := ls
		ls = le + 1
		if len(line) > 400 || !bytes.Contains(line, []byte("=")) && !bytes.Contains(line, []byte("define(")) {
			continue
		}
		hit := false
		for _, w := range topicWords {
			if bytes.Contains(ll, w) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		var name, rest string
		var restOff int
		if m := constAssignRe.FindSubmatchIndex(line); m != nil {
			name, rest, restOff = string(line[m[2]:m[3]]), string(line[m[4]:m[5]]), m[4]
		} else if lang == lexctx.LangPHP {
			if m := phpDefineRe.FindSubmatchIndex(line); m != nil {
				name, rest, restOff = string(line[m[2]:m[3]]), string(line[m[4]:m[5]]), m[4]
			}
		}
		if name == "" || masked[start+restOff] != content[start+restOff] {
			continue
		}
		toks := nameTokens(name)
		if !lifetimeTopic(toks) || !lifetimeDurationWord(toks) || excludedLifetimeName(toks) {
			continue
		}
		rhs := strings.TrimSpace(rest)
		if i := strings.IndexByte(rhs, ';'); i >= 0 {
			rhs = rhs[:i]
		}
		rhs = strings.TrimRight(strings.TrimSpace(rhs), ",")
		for strings.HasSuffix(rhs, ")") && strings.Count(rhs, ")") > strings.Count(rhs, "(") {
			rhs = strings.TrimSpace(rhs[:len(rhs)-1]) // the call's own closing parenthesis
		}
		ms, ok := constantMs(toks, rhs)
		if !ok {
			continue
		}
		out = append(out, lifetime{off: start + restOff, kind: kindAbsolute, configured: rhs, ms: ms, where: lang.String()})
	}
	return out
}

// constantMs is the duration a named constant holds, or false when its unit
// cannot be told: from the value itself (Duration.ofDays, timedelta, N.days,
// N * time.Hour), from the name's last word, from MAX_AGE, or from a trailing
// `* 1000`.
func constantMs(toks []string, rhs string) (float64, bool) {
	if ms, ok := evalSymbolic(rhs); ok {
		return ms, true
	}
	val, trailing1000, ok := evalProduct(rhs)
	if !ok {
		return 0, false
	}
	unit, weak := nameUnit(toks)
	switch {
	case unit > 0 && !weak:
		return val * unit, true
	case trailing1000:
		return val, true
	case unit > 0:
		return val * unit, true
	}
	return 0, false
}

// ---- values -----------------------------------------------------------------

var (
	numPat       = `\d[\d_]*(?:\.\d+)?`
	durOfRe      = regexp.MustCompile(`\b(?:Duration\.of(Days|Hours|Minutes|Seconds|Millis)|TimeSpan\.From(Days|Hours|Minutes|Seconds|Milliseconds))\(\s*(` + numPat + `(?:\s*\*\s*` + numPat + `)*)[lLdD]?\s*\)`)
	timeUnitRe   = regexp.MustCompile(`\bTimeUnit\.(DAYS|HOURS|MINUTES|SECONDS|MILLISECONDS)\.to\w+\(\s*(` + numPat + `)[lL]?\s*\)`)
	timedeltaRe  = regexp.MustCompile(`\btimedelta\(([^)]*)\)`)
	timedeltaArg = regexp.MustCompile(`\b(weeks|days|hours|minutes|seconds|milliseconds)\s*=\s*(` + numPat + `)`)
	nDotRe       = regexp.MustCompile(`\b(` + numPat + `)\s*\.\s*(days?|hours?|minutes?|seconds?|weeks?)\b`)
	goDurCastRe  = regexp.MustCompile(`time\.Duration\(\s*(` + numPat + `)\s*\)`)
	envDefault   = regexp.MustCompile(`\benv\(\s*['"][^'"]*['"]\s*,\s*(\d+)\s*\)`)
)

func unitMs(name string) float64 {
	switch strings.ToLower(name) {
	case "days", "day":
		return msDay
	case "weeks", "week":
		return 7 * msDay
	case "hours", "hour":
		return msHour
	case "minutes", "minute":
		return msMinute
	case "seconds", "second":
		return msSecond
	case "millis", "milliseconds", "millisecond":
		return 1
	}
	return 0
}

func parseNum(s string) (float64, bool) {
	n, err := strconv.ParseFloat(strings.ReplaceAll(s, "_", ""), 64)
	return n, err == nil
}

// evalDuration reads a value written as a duration, or a number in bare
// milliseconds-per-unit (zero: a number alone is not a duration).
func evalDuration(rhs string, bare float64) (float64, bool) {
	rhs = strings.TrimSpace(rhs)
	rhs = strings.TrimSpace(strings.Trim(rhs, `"'`))
	if m := envDefault.FindStringSubmatch(rhs); m != nil {
		rhs = m[1]
	}
	if ms, ok := evalSymbolic(rhs); ok {
		return ms, true
	}
	if bare <= 0 {
		return 0, false
	}
	val, _, ok := evalProduct(rhs)
	if !ok {
		return 0, false
	}
	return val * bare, true
}

// evalSymbolic reads a value that carries its own unit.
func evalSymbolic(rhs string) (float64, bool) {
	if m := durOfRe.FindStringSubmatch(rhs); m != nil {
		u := m[1] + m[2]
		if n, _, ok := evalProduct(m[3]); ok && unitMs(u) > 0 {
			return n * unitMs(u), true
		}
	}
	if m := timeUnitRe.FindStringSubmatch(rhs); m != nil {
		if n, ok := parseNum(m[2]); ok {
			return n * unitMs(m[1]), true
		}
	}
	if m := timedeltaRe.FindStringSubmatch(rhs); m != nil {
		var total float64
		found := false
		for _, a := range timedeltaArg.FindAllStringSubmatch(m[1], -1) {
			if n, ok := parseNum(a[2]); ok {
				total += n * unitMs(a[1])
				found = true
			}
		}
		if !found {
			if first, _, _ := strings.Cut(m[1], ","); !strings.Contains(first, "=") {
				if n, ok := parseNum(strings.TrimSpace(first)); ok {
					return n * msDay, true
				}
			}
			return 0, false
		}
		return total, true
	}
	if m := nDotRe.FindStringSubmatch(rhs); m != nil {
		if n, ok := parseNum(m[1]); ok {
			return n * unitMs(m[2]), true
		}
	}
	if strings.Contains(rhs, "time.") {
		return evalGoDuration(rhs)
	}
	return 0, false
}

var goTimeUnits = map[string]float64{"time.Hour": msHour, "time.Minute": msMinute, "time.Second": msSecond, "time.Millisecond": 1}

// evalGoDuration reads a product that has a time.Hour, time.Minute or
// time.Second factor.
func evalGoDuration(rhs string) (float64, bool) {
	rhs = goDurCastRe.ReplaceAllString(rhs, "$1")
	rhs = strings.NewReplacer("(", "", ")", "", " ", "", "\t", "").Replace(rhs)
	val, units := 1.0, 0
	for _, f := range strings.Split(rhs, "*") {
		if u, ok := goTimeUnits[f]; ok {
			val *= u
			units++
			continue
		}
		n, ok := parseNum(strings.TrimRight(f, "lLuU"))
		if !ok {
			return 0, false
		}
		val *= n
	}
	return val, units == 1
}

// evalProduct reads a number or a product of numbers. The second result is
// true when the last factor of a product is 1000.
func evalProduct(expr string) (val float64, trailing1000, ok bool) {
	expr = strings.NewReplacer("(", "", ")", "", " ", "", "\t", "").Replace(strings.TrimSpace(expr))
	if expr == "" {
		return 0, false, false
	}
	val = 1
	parts := strings.Split(expr, "*")
	for _, f := range parts {
		n, ok := parseNum(strings.TrimRight(f, "lLuU"))
		if !ok || n < 0 {
			return 0, false, false
		}
		val *= n
	}
	last, _ := parseNum(strings.TrimRight(parts[len(parts)-1], "lLuU"))
	return val, len(parts) > 1 && last == 1000, true
}
