// Package appconfig reports application security settings written into the
// source: a web framework's debug mode switched on, cross-origin access opened
// to every origin, a JSON Web Token read without its signature checked.
//
// Each is a decision the developer wrote down as a literal -- `debug=True`,
// `"*"`, `verify=False`, a decode call that by its definition does not verify
// -- so each is reported where it is written, with high confidence that the
// setting is what the line says. Whether it reaches production is decided by
// deployment, which a file does not show; settings files named for local or
// development use and test paths are therefore skipped.
package appconfig

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// Rule IDs.
const (
	RuleDebugMode  = "APPCFG-001"
	RuleCORSAny    = "APPCFG-002"
	RuleJWTNoVerif = "APPCFG-003"
)

// pattern is one way of writing a setting, in the languages whose files it
// is matched against.
type pattern struct {
	langs []lexctx.Lang
	// need is a literal every match contains ("a|b": one of them). A file without it is not
	// matched against re at all: most files hold none of these settings, and
	// a regex that cannot start from a literal scans the whole file.
	need string
	re   *regexp.Regexp
	// fileOK, when set, restricts the pattern to files it accepts (Django's
	// DEBUG = True means something only in a settings module).
	fileOK func(path string) bool
	// near, when set, is a literal that must occur within nearWindow bytes
	// of the match (`secure: false` is a cookie's only beside "cookie").
	near string
	// valueOK, when set, decides on the literal a match captured in its
	// first group (a key named "JWT_SECRET" is the variable's name, not one).
	valueOK func(value string) bool
	// nameOK, when set, decides on the identifier a match captured in its
	// first group; the value is then the second.
	nameOK func(name string) bool
	// whole matches re over the whole file. Otherwise re runs only on the
	// lines around each occurrence of need: from windowLinesBefore lines
	// above it to matchWindow bytes past its line. A regex that cannot begin
	// with its literal scans a whole file wherever the literal occurs, which
	// on a minified bundle is most of the cost. A pattern whose match can
	// start further above its literal (`[^;]*?` across a builder chain)
	// must be whole.
	whole bool
	// unless, when set, is what a file that does the safe thing somewhere
	// contains: a nimbus SignedJWT.parse is unverified only in a file that
	// never calls verify.
	unless *regexp.Regexp
	// notWhen, when set, reads the file once and returns what says of a match, by
	// its offset, that this use is the safe one.
	notWhen func(content []byte) func(off int) bool
}

const nearWindow = 300

type rule struct {
	id, cwe, message, description, remediation string
	severity                                   findings.Severity
	tags                                       []string
	patterns                                   []pattern
	// confidence defaults to high: the setting is written as a literal.
	confidence findings.Confidence
	// references are cited in addition to the rule's CWE page.
	references []string
}

func (r rule) conf() findings.Confidence {
	if r.confidence == "" {
		return findings.ConfidenceHigh
	}
	return r.confidence
}

// allRules is every rule the analyzer reports: settings, cookie flags,
// signing keys, secret fallbacks in configuration.
var allRules = append(append(append(append(append(append(append(append(append(append(append([]rule{}, builtin...), cookieRules...), signingKeyRules...), secretFallbackRules...), csrfRules...), framingRules...), defaultCredRules...), plainHTTPRules...), identityCookieRules...), jwtExpiryRules...), sessionLifetimeRules...)

var (
	py   = []lexctx.Lang{lexctx.LangPython}
	js   = []lexctx.Lang{lexctx.LangJavaScript}
	java = []lexctx.Lang{lexctx.LangJava, lexctx.LangKotlin}
	goL  = []lexctx.Lang{lexctx.LangGo}
)

var builtin = []rule{
	{
		id: RuleDebugMode, cwe: "CWE-215", severity: findings.SeverityMedium,
		message:     "Web framework debug mode is enabled in source",
		description: "Web framework debug mode enabled in source (Flask app.run(debug=True), app.debug = True, DEBUG config, Django settings DEBUG = True or read from the environment with a default that turns it on, FastAPI(debug=True)); Spring stack traces in error responses, every actuator endpoint or a sensitive one (env, heapdump, configprops, threaddump, shutdown, ...) exposed over HTTP, the H2 console, JSF Development stage",
		remediation: "Debug mode serves stack traces, local variables and, in Flask/Werkzeug, an interactive debugger that runs code. Read it from the environment and default to off: `debug=os.environ.get(\"FLASK_DEBUG\") == \"1\"`, Django `DEBUG = env.bool(\"DEBUG\", False)`.",
		tags:        []string{"debug", "configuration", "owasp-a05"},
		patterns: []pattern{
			{langs: py, need: "debug", re: regexp.MustCompile(`\b[A-Za-z_]\w*\.run\s*\([^)\n]*\bdebug\s*=\s*True\b`)},
			{langs: py, need: ".debug", re: regexp.MustCompile(`(?m)^\s*[A-Za-z_]\w*\.debug\s*=\s*True\b`)},
			{langs: py, need: "DEBUG", re: regexp.MustCompile(`\.config\s*\[\s*['"]DEBUG['"]\s*\]\s*=\s*True\b`)},
			{langs: py, need: "DEBUG", re: regexp.MustCompile(`\.config\.update\s*\([^)\n]*\bDEBUG\s*=\s*True\b`)},
			// Tornado: Application(..., debug=True) or a settings dict holding
			// "debug": True. The dict form starts at the "{" or "," before the
			// key, since a match must start in code.
			{langs: py, need: "debug", near: "tornado", re: regexp.MustCompile(`\bApplication\s*\([^)\n]*\bdebug\s*=\s*True\b`)},
			{langs: py, need: "debug", near: "tornado", re: regexp.MustCompile(`[{,]\s*["']debug["']\s*:\s*True\b`)},
			{langs: py, need: "FastAPI", re: regexp.MustCompile(`\bFastAPI\s*\([^)\n]*\bdebug\s*=\s*True\b`)},
			{langs: py, need: "DEBUG", re: regexp.MustCompile(`(?m)^DEBUG\s*=\s*True\b`), fileOK: isDjangoSettings},
			// Read from the environment, but on when the variable is unset:
			// os.environ.get("DJANGO_DEBUG", "1") == "1", env_bool("DEBUG", True),
			// config("DEBUG", default=True, cast=bool).
			{langs: py, need: "DEBUG", re: regexp.MustCompile(`(?m)^DEBUG\s*=[^\n#]*\b(?:os\s*\.\s*environ\s*\.\s*get|os\s*\.\s*getenv|getenv|env\s*\.\s*bool|env|_?env_bool|config)\s*\(\s*["'][A-Za-z_]\w*["']\s*,\s*(?:default\s*=\s*)?(?:True\b|1\b|["'](?:1|[Tt]rue|TRUE|[Yy]es|YES|[Oo]n|ON)["'])`), fileOK: isDjangoSettings},
		},
	},
	{
		id: RuleCORSAny, cwe: "CWE-942", severity: findings.SeverityMedium,
		message:     "Cross-origin access is allowed from any origin",
		description: "CORS policy allows every origin (\"*\", an argument-less cors()/CORS(app), allow-all settings), or echoes the request's Origin header back as the allowed origin without checking it",
		remediation: "List the origins that may call the API. With credentials, a wildcard or a reflected origin lets any site read authenticated responses. Spring: allowedOrigins(\"https://app.example.com\"); Express: cors({ origin: [\"https://app.example.com\"] }); Flask-CORS: CORS(app, origins=[...]); FastAPI: allow_origins=[...].",
		tags:        []string{"cors", "configuration", "owasp-a05"},
		patterns: []pattern{
			{langs: java, need: "llowedOrigin", re: regexp.MustCompile(`\.\s*(?:addAllowedOrigin|addAllowedOriginPattern|allowedOrigins|allowedOriginPatterns|setAllowedOrigins|setAllowedOriginPatterns)\s*\(\s*(?:(?:List|Arrays)\s*\.\s*(?:of|asList)\s*\(\s*)?"\*"`)},
			{langs: java, need: "@CrossOrigin", re: regexp.MustCompile(`@CrossOrigin\s*(?:\(\s*\)|\(\s*(?:origins\s*=\s*|value\s*=\s*)?\{?\s*"\*"|$|\n)`)},
			// The wildcard as any attribute of the annotation, with or without
			// credentials: originPatterns = "*", Micronaut's allowedOriginsRegex
			// matching everything.
			{langs: java, need: "@CrossOrigin", re: regexp.MustCompile(`@CrossOrigin\s*\([^)]*?\b(?:origins|value|originPatterns|allowedOrigins)\s*=\s*\{?\s*"\*"`)},
			{langs: java, need: "@CrossOrigin", re: regexp.MustCompile(`@CrossOrigin\s*\([^)]*?\ballowedOriginsRegex\s*=\s*"\^?\.[*+]\$?"`)},
			{langs: append(append([]lexctx.Lang{}, java...), js...), need: "ccess-", re: regexp.MustCompile(`(?i)\b(?:setHeader|addHeader|header|set)\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']`)},
			{langs: js, need: "cors", re: regexp.MustCompile(`\bcors\s*\(\s*\)`)},
			{langs: js, need: "cors", re: regexp.MustCompile(`\bcors\s*\(\s*\{[^}]*\borigin\s*:\s*(?:["']\*["']|true\b)`)},
			{langs: py, need: "CORS", re: regexp.MustCompile(`\bCORS\s*\(\s*[A-Za-z_]\w*\s*\)`)},
			{langs: py, need: "CORS", re: regexp.MustCompile(`\bCORS\s*\([^)\n]*\borigins['"]?\s*[:=]\s*["']\*["']`)},
			{langs: py, need: "allow_origins", re: regexp.MustCompile(`\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]`)},
			{langs: py, need: "CORS_", re: regexp.MustCompile(`(?m)^\s*CORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True\b`)},
			{langs: py, need: "Access-Control-Allow-Origin", re: regexp.MustCompile(`\[\s*["']Access-Control-Allow-Origin["']\s*\]\s*=\s*["']\*["']`)},
			{langs: py, need: "Access-Control-Allow-Origin", re: regexp.MustCompile(`\.(?:set|add|send_header)\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']`)},
			// Go: net/http, rs/cors, gin-contrib/cors.
			{langs: goL, need: "Access-Control-Allow-Origin", re: regexp.MustCompile(`\.\s*(?:Set|Add)\s*\(\s*"Access-Control-Allow-Origin"\s*,\s*"\*"`)},
			{langs: goL, need: "AllowAll", re: regexp.MustCompile(`\bcors\s*\.\s*AllowAll\s*\(\s*\)`)},
			{langs: goL, need: "AllowAllOrigins", re: regexp.MustCompile(`\bAllowAllOrigins\s*:\s*true\b`)},
			{langs: goL, need: "Origins", re: regexp.MustCompile(`\bAllow(?:ed)?Origins\s*:\s*\[\]string\s*\{\s*"\*"`)},
			{langs: goL, need: "AllowOriginFunc", re: regexp.MustCompile(`\bAllowOriginFunc\s*:\s*func\s*\([^)]*\)\s*bool\s*\{\s*return\s+true\b`)},
			// ASP.NET Core.
			{langs: csL, need: "AllowAnyOrigin", re: regexp.MustCompile(`\.\s*AllowAnyOrigin\s*\(\s*\)`)},
			{langs: csL, need: "SetIsOriginAllowed", re: regexp.MustCompile(`\.\s*SetIsOriginAllowed\s*\(\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*true\b`)},
			{langs: csL, need: "WithOrigins", re: regexp.MustCompile(`\.\s*WithOrigins\s*\(\s*"\*"`)},
			{langs: csL, need: "Access-Control-Allow-Origin", re: regexp.MustCompile(`\bHeaders\s*(?:\.\s*(?:Add|Append|TryAdd)\s*\(\s*"Access-Control-Allow-Origin"\s*,|\[\s*"Access-Control-Allow-Origin"\s*\]\s*=)\s*"\*"`)},
			// PHP: a header line, Laravel's config/cors.php, a response object.
			{langs: phpL, need: "ccess-Control-Allow-Origin", re: regexp.MustCompile(`(?i)\bheader\s*\(\s*["']Access-Control-Allow-Origin\s*:\s*\*\s*["']`)},
			{langs: phpL, need: "allowed_origins", re: regexp.MustCompile(`["']allowed_origins["']\s*=>\s*\[\s*["']\*["']`)},
			{langs: phpL, need: "Access-Control-Allow-Origin", re: regexp.MustCompile(`->\s*(?:header|set|withHeader)\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']`)},
			// Ruby: rack-cors, a Rails or Sinatra response header.
			{langs: rbL, need: "origins", re: regexp.MustCompile(`(?m)^[ \t]*origins[ \t(]+["']\*["']`)},
			{langs: rbL, need: "Access-Control-Allow-Origin", re: regexp.MustCompile(`\bheaders\s*\[\s*["']Access-Control-Allow-Origin["']\s*\]\s*=\s*["']\*["']`)},
		},
	},
	{
		id: RuleJWTNoVerif, cwe: "CWE-347", severity: findings.SeverityHigh,
		message:     "JSON Web Token is read without verifying its signature",
		description: "JWT decoded without signature verification (jwt.decode with verification off, auth0 JWT.decode, jjwt parse() and its unsigned parsers parseClaimsJwt/parseUnsecuredClaims, nimbus SignedJWT/JWTParser.parse in a file that never verifies, jsonwebtoken decode(), jose decodeJwt, golang-jwt ParseUnverified, the none algorithm anywhere in the accepted list)",
		remediation: "Verify the token before trusting any claim in it: PyJWT jwt.decode(token, key, algorithms=[\"RS256\"]); auth0 JWT.require(algorithm).build().verify(token); jjwt parseSignedClaims / parseClaimsJws; jsonwebtoken jwt.verify; golang-jwt jwt.Parse with a key function. Never accept the none algorithm.",
		tags:        []string{"jwt", "authentication", "owasp-a02"},
		patterns: []pattern{
			{langs: py, need: "verify", re: regexp.MustCompile(`\bjwt\.decode\s*\([^)\n]*\bverify\s*=\s*False\b`)},
			{langs: py, need: "verify_signature", re: regexp.MustCompile(`["']verify_signature["']\s*:\s*False\b`)},
			{langs: append(append([]lexctx.Lang{}, py...), js...), need: "algorithms", re: regexp.MustCompile(`\balgorithms\s*[=:]\s*\[[^\]]{0,200}?["']none["']`)},
			{langs: java, need: "JWT", re: regexp.MustCompile(`\bJWT\s*\.\s*decode\s*\(`)},
			{langs: java, need: "Jwts", whole: true, re: regexp.MustCompile(`\bJwts\s*\.\s*parser(?:Builder)?\s*\(\s*\)[^;]*?\.\s*parse\s*\(`)},
			{langs: js, need: "decode", re: regexp.MustCompile(`\b(?:jwt|jsonwebtoken)\s*\.\s*decode\s*(?:<[^<>\n]*>)?\s*\(`)},
			// jose's decodeJwt reads the claims without the key; jwtVerify is
			// the checked read.
			{langs: js, need: "decodeJwt", re: regexp.MustCompile(`\bdecodeJwt\s*(?:<[^<>\n]*>)?\s*\(`), unless: regexp.MustCompile(`\bjwtVerify\s*\(`)},
			// jjwt's unsigned-token parsers: parseClaimsJwt accepts only a JWT
			// with no signature, parseUnsecuredClaims is its 0.12 name.
			{langs: java, need: "parseClaimsJwt|parseUnsecured|parsePlaintextJwt|parseContentJwt", re: regexp.MustCompile(`\.\s*(?:parseClaimsJwt|parseUnsecuredClaims|parseUnsecuredContent|parsePlaintextJwt|parseContentJwt)\s*\(`)},
			// nimbus parses without verifying; the signature is checked only by
			// verify(verifier) or a JWTProcessor.
			{langs: java, need: "SignedJWT|JWTParser|PlainJWT", re: regexp.MustCompile(`\b(?:SignedJWT|JWTParser|PlainJWT)\s*\.\s*parse\s*\(`), unless: regexp.MustCompile(`\.\s*verify\s*\(|JWTProcessor\b|\.\s*process\s*\(`)},
			{langs: goL, need: "ParseUnverified", re: regexp.MustCompile(`\.\s*ParseUnverified\s*\(`), notWhen: readsOnlyKeyHeader},
		},
	},
}

// isDjangoSettings accepts a Django settings module other than one named for
// local or development use.
func isDjangoSettings(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(p)
	inSettings := base == "settings.py" || strings.Contains(p, "/settings/") || strings.HasPrefix(base, "settings_")
	if !inSettings {
		return false
	}
	for _, dev := range []string{"local", "dev", "development", "test", "ci"} {
		if strings.TrimSuffix(base, ".py") == dev || strings.Contains(base, "_"+dev) || strings.Contains(base, dev+"_") {
			return false
		}
	}
	return true
}

// Analyzer reports the settings in builtin.
type Analyzer struct{}

// NewAnalyzer returns the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the analyzer's rules for the catalog.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	for _, r := range allRules {
		rs.Add(&rules.Rule{
			ID:          r.id,
			Version:     "1.0",
			Description: r.description,
			Severity:    r.severity,
			Confidence:  r.conf(),
			Tags:        r.tags,
			Remediation: r.remediation,
			References:  append([]string{"https://cwe.mitre.org/data/definitions/" + strings.TrimPrefix(r.cwe, "CWE-") + ".html"}, r.references...),
			Metadata:    map[string]string{"cwe": r.cwe},
		})
	}
	return rs
}

// langByExt is the language each scanned extension is read as.
var langByExt = map[string]lexctx.Lang{
	".py": lexctx.LangPython, ".java": lexctx.LangJava, ".kt": lexctx.LangKotlin, ".go": lexctx.LangGo,
	".js": lexctx.LangJavaScript, ".jsx": lexctx.LangJavaScript, ".mjs": lexctx.LangJavaScript, ".cjs": lexctx.LangJavaScript,
	".ts": lexctx.LangJavaScript, ".tsx": lexctx.LangJavaScript, ".mts": lexctx.LangJavaScript, ".cts": lexctx.LangJavaScript,
}

// configExt are the configuration files read for cookie flags: Spring
// properties and YAML, Tomcat's context.xml.
var configExt = map[string]bool{".properties": true, ".yml": true, ".yaml": true, ".xml": true}

// triggers is a cheap prefilter: a file that names none of these cannot match.
var triggers = [][]byte{[]byte("csrf"), []byte("CSRF"), []byte("MIDDLEWARE"), []byte("debug"), []byte("DEBUG"), []byte("rigin"), []byte("CORS"), []byte("cors"), []byte("decode"), []byte("parse"), []byte("Unverified"), []byte("none"), []byte("ookie"), []byte("ession("), []byte("httpOnly"), []byte("httponly"), []byte("HttpOnly"), []byte("SESSION_COOKIE"), []byte("ecret"), []byte("ECRET"), []byte("sign("), []byte("verify("), []byte("encode("), []byte("HMAC"), []byte("SigningKey"), []byte("signWith"), []byte("cookieParser("), []byte("rame-Options"), []byte("RAME-OPTIONS"), []byte("rame-options"), []byte("frameOptions"), []byte("frame-ancestors"), []byte("ecurity-Policy"), []byte("ECURITY-POLICY"), []byte("ecurity-policy"), []byte("frameguard"), []byte("xFrameOptions"), []byte("xframe_options_exempt"), []byte("X_FRAME_OPTIONS"), []byte("headers("), []byte("sessionFixation")}

// ScanArtifacts reports the settings across the discovered source files.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	// APPCFG-013 reads the project in two passes: a plugin's sign calls are
	// judged against the registrations of every file, so they wait here.
	var registry jwtRegistry
	var pending []pendingJWT
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		if source.IsTestPath(art.Path) {
			continue
		}
		ext := strings.ToLower(filepath.Ext(art.Path))
		lang, ok := langByExt[ext]
		extra, extraOK := plainHTTPExtraExt[ext]
		// APPCFG-011 also reads .env, shell, Dockerfile, Terraform, TOML and
		// INI files and a few more languages; no other rule does.
		credFile := credFileKind(art.Path, ok) != credNone
		// APPCFG-014 also reads Spring and Sa-Token YAML and properties, php.ini
		// and the source files of every language it covers.
		sessFile, _ := sessionFile(art.Path)
		_, idOnly := identityCookieExtraExt[ext] // only APPCFG-015 reads these
		if !ok && !extraOK && !configExt[ext] && !credFile && sessFile == sessNone && !idOnly {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil {
			continue
		}
		found := append(scanCookieConfig(art.Path, content), scanSecretFallback(art.Path, content)...)
		found = append(found, scanDebugConfig(art.Path, content)...)
		if ok {
			found = append(found, scanSourceFile(art.Path, lang, content)...)
		} else {
			if credFile {
				found = append(found, scanDefaultCredFile(art.Path, content)...)
			}
			if extraOK {
				found = append(found, scanPlainHTTPCred(art.Path, extra, content)...)
				found = append(found, scanCookieSource(art.Path, extra, content)...)
				found = append(found, scanSecretFallbackCode(art.Path, extra, content)...)
				found = append(found, scanCORSExtraLang(art.Path, extra, content)...)
			}
		}
		if jl := lang; ok || extraOK {
			if !ok {
				jl = extra
			}
			js := scanJWTFile(art.Path, jl, content)
			found = append(found, js.findings...)
			registry.merge(js.registry)
			pending = append(pending, js.pending...)
		}
		found = append(found, scanSessionLifetime(art.Path, content)...)
		found = append(found, scanIdentityCookies(art.Path, content)...)
		for _, f := range found {
			fs.Add(f)
		}
	}
	for _, f := range registry.resolve(pending) {
		fs.Add(f)
	}
	return fs, nil
}

// ScanFile returns the findings in one file. A match counts only when it
// starts in code: the raw text is matched so literals such as "*" are visible,
// and a match whose first byte is inside a comment or string is dropped.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	return append(scanSourceFile(path, lang, content), scanJWTExpiryFile(path, lang, content)...)
}

// scanSourceFile is ScanFile without APPCFG-013, which needs the whole
// project's plugin registrations and is read by ScanArtifacts in two passes.
func scanSourceFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	out := append(scanFilePatterns(path, lang, content), scanDefaultCred(path, content, lang, true)...)
	out = append(out, scanSecretFallbackCode(path, lang, content)...)
	out = append(out, scanCORSReflection(path, lang, content)...)
	out = append(out, scanDjangoFraming(path, lang, content)...)
	return append(out, scanPlainHTTPCred(path, lang, content)...)
}

func scanFilePatterns(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if !hasTrigger(content) {
		return nil
	}
	out, masked, seen := rulePatternFindings(path, lang, content)
	if masked == nil {
		masked = lexctx.MaskNonCode(lang, content)
	}
	for _, f := range append(scanCookies(path, lang, content, masked), append(scanDjangoCSRF(path, lang, content), scanCSRFExempt(path, lang, content)...)...) {
		key := f.RuleID + ":" + strconv.Itoa(f.Location.StartLine)
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// rulePatternFindings matches every rule's patterns written for lang. It
// returns the code mask when it had to build one, and the rule:line keys it
// reported, so a caller adding findings of its own reports each line once.
func rulePatternFindings(path string, lang lexctx.Lang, content []byte) (out []findings.Finding, masked []byte, seen map[string]bool) {
	seen = map[string]bool{}
	for _, r := range allRules {
		for _, p := range r.patterns {
			if !slices.Contains(p.langs, lang) || (p.fileOK != nil && !p.fileOK(path)) || !containsAny(content, p.need) || (p.unless != nil && p.unless.Match(content)) {
				continue
			}
			var isSafe func(off int) bool // read once, when a match asks
			for _, loc := range p.matches(content) {
				if !p.groupsOK(content, loc) {
					continue
				}
				start := firstNonSpace(content, loc[0], loc[1])
				if masked == nil {
					masked = lexctx.MaskNonCode(lang, content)
				}
				if start < 0 || masked[start] != content[start] {
					continue // in a comment or a string
				}
				if p.near != "" && !bytes.Contains(content[max(0, start-nearWindow):min(len(content), start+nearWindow)], []byte(p.near)) {
					continue
				}
				if p.notWhen != nil {
					if isSafe == nil {
						isSafe = p.notWhen(content)
					}
					if isSafe(start) {
						continue
					}
				}
				line := lexctx.LineForOffset(content, start)
				key := r.id + ":" + strconv.Itoa(line)
				if seen[key] || (r.id == RuleFramingOff && (seen[r.id+":"+strconv.Itoa(line-1)] || seen[r.id+":"+strconv.Itoa(line-2)])) {
					// One decision written as two adjacent statements (the
					// header removed, then frame-ancestors * set) is one finding.
					continue
				}
				seen[key] = true
				out = append(out, findings.Finding{
					RuleID:     r.id,
					Severity:   r.severity,
					Confidence: r.conf(),
					Message:    r.message,
					Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
					Metadata:   map[string]string{"cwe": r.cwe, "language": lang.String()},
				})
			}
		}
	}
	return out, masked, seen
}

func hasTrigger(content []byte) bool {
	for _, t := range triggers {
		if bytes.Contains(content, t) {
			return true
		}
	}
	return false
}

// firstNonSpace is the offset of the first non-whitespace byte in [from, to),
// or -1. A pattern anchored at a line start begins with indentation, which is
// code in the mask either way; the decision is made on what follows it.
func firstNonSpace(b []byte, from, to int) int {
	for i := from; i < to; i++ {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			continue
		}
		return i
	}
	return -1
}

// groupsOK applies nameOK and valueOK to a match's captured groups: with
// nameOK the name is group 1 and the value group 2, otherwise the value is 1.
func (p pattern) groupsOK(content []byte, loc []int) bool {
	group := func(i int) (string, bool) {
		if len(loc) < 2*i+2 || loc[2*i] < 0 {
			return "", false
		}
		return string(content[loc[2*i]:loc[2*i+1]]), true
	}
	vi := 1
	if p.nameOK != nil {
		if n, ok := group(1); ok && !p.nameOK(n) {
			return false
		}
		vi = 2
	}
	if p.valueOK != nil {
		if v, ok := group(vi); ok && !p.valueOK(v) {
			return false
		}
		// A literal concatenated with more ("crm_live_" + random) is a
		// prefix of a value built at run time, not the value.
		if end := loc[2*vi+1] + 1; end > 0 && end <= len(content) && nextIsPlus(content[end:]) {
			return false
		}
	}
	return true
}

func nextIsPlus(b []byte) bool {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '+':
			return true
		}
		return false
	}
	return false
}

// containsAny reports whether content holds any of need's "|"-separated
// literals.
func containsAny(content []byte, need string) bool {
	for _, n := range strings.Split(need, "|") {
		if bytes.Contains(content, []byte(n)) {
			return true
		}
	}
	return false
}

// wholeAll matches every pattern over the whole file (the equivalence
// check compares the two).
var wholeAll = false

// windowLinesBefore is how many lines above its literal a match may start.
const windowLinesBefore = 2

// matchWindow is how far past the line holding need a windowed match may
// run (a fallback written on the next line).
const matchWindow = 400

// matches returns re's submatch indexes in content, whole-file or windowed.
func (p pattern) matches(content []byte) [][]int {
	if p.whole || wholeAll {
		return p.submatches(content, p.re.FindAllIndex(content, -1), 0)
	}
	var out [][]int
	done := map[int]bool{} // one window per line start
	for _, n := range strings.Split(p.need, "|") {
		for off := 0; ; {
			i := bytes.Index(content[off:], []byte(n))
			if i < 0 {
				break
			}
			at := off + i
			off = at + len(n)
			ol := bytes.LastIndexByte(content[:at], '\n') + 1 // the literal's line
			if done[ol] {
				continue
			}
			done[ol] = true
			ls := ol
			for k := 0; k < windowLinesBefore && ls > 0; k++ {
				ls = bytes.LastIndexByte(content[:ls-1], '\n') + 1
			}
			le := bytes.IndexByte(content[at:], '\n')
			if le < 0 {
				le = len(content)
			} else {
				le += at
			}
			end := min(len(content), le+matchWindow)
			var first [][]int
			for _, m := range p.re.FindAllIndex(content[ls:end], -1) {
				if m[0] > le-ls {
					break // starts on a later line: that line's own window has it
				}
				first = append(first, m)
			}
			out = append(out, p.submatches(content[ls:end], first, ls)...)
		}
	}
	return out
}

// submatches turns match positions in b into submatch indexes offset by base.
// Groups are extracted only for a pattern that reads them, and only over the
// matched text: Go matches positions with its fast engine, and group
// extraction over a whole file is several times slower.
func (p pattern) submatches(b []byte, locs [][]int, base int) [][]int {
	out := make([][]int, 0, len(locs))
	for _, l := range locs {
		m := []int{l[0], l[1]}
		if p.valueOK != nil || p.nameOK != nil {
			if sm := p.re.FindSubmatchIndex(b[l[0]:l[1]]); sm != nil {
				m = sm
				for k := range m {
					if m[k] >= 0 {
						m[k] += l[0]
					}
				}
			}
		}
		for k := range m {
			if m[k] >= 0 {
				m[k] += base
			}
		}
		out = append(out, m)
	}
	return out
}
