package appconfig

import (
	"regexp"
	"slices"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// APPCFG-007 in source code: an environment lookup for a credential with a
// literal default (CWE-798).
//
//	process.env.PARTNER_API_KEY || 'pk_live_...'            JavaScript/TypeScript
//	os.getenv("DB_PASSWORD", "postgres")                    Python
//	System.getenv().getOrDefault("TOKEN_SECRET", "dev-...") Java/Kotlin
//	cmp.Or(os.Getenv("API_TOKEN"), "dev-token")             Go
//	ENV.fetch("API_KEY", "dev-key")                         Ruby
//	getenv('DB_PASSWORD') ?: 'secret'                       PHP
//	Environment.GetEnvironmentVariable("API_KEY") ?? "dev"  C#
//
// The lookup reads as configuration taken from the environment; the default is
// what the program runs with wherever the variable is unset, and it is in the
// repository. It is the claim the configuration-file form makes, in the code
// that does the same thing.
//
// The name of the VARIABLE decides whether it is a credential: a password,
// secret, token, API key, credential, private/access/signing key, or a name
// ending in KEY (PRICING_FEED_KEY). A variable that holds something about a
// credential (DB_PASSWORD_FILE, JWT_SECRET_TTL, API_KEY_HEADER, CACHE_KEY,
// PUBLIC_KEY) is not reported, nor is a default that is empty, a reference
// (${X}, {{x}}), another variable's name, or a <placeholder>.
//
// In JavaScript and Python a secret or signing-key name (JWT_SECRET,
// SESSION_SECRET, SECRET_KEY) is APPCFG-006's: those fallbacks are reported
// there as a signing key anyone can forge with (CWE-321), and once is enough.

// fallbackLit is a quoted default; one of groups 2-4 holds its text.
const fallbackLit = `(?:"([^"\n\\]*)"|'([^'\n\\]*)'|` + "`([^`\\n$\\\\]*)`" + `)`

// envVar is a variable name; group 1.
const envVar = `([A-Za-z_][A-Za-z0-9_.-]*)`

// codeFallbacks are the lookups with a literal default, by language. Group 1
// is the variable's name.
var codeFallbacks = []struct {
	langs []lexctx.Lang
	need  string
	re    *regexp.Regexp
}{
	{js, "env", regexp.MustCompile(`\b(?:process|import\.meta)\s*\.\s*env\s*\.\s*` + envVar + `\s*(?:\|\||\?\?)\s*` + fallbackLit)},
	{js, "env", regexp.MustCompile(`\bprocess\s*\.\s*env\s*\[\s*["'` + "`" + `]` + envVar + `["'` + "`" + `]\s*\]\s*(?:\|\||\?\?)\s*` + fallbackLit)},
	{js, "env", regexp.MustCompile(`\bDeno\s*\.\s*env\s*\.\s*get\s*\(\s*["']` + envVar + `["']\s*\)\s*(?:\|\||\?\?)\s*` + fallbackLit)},
	{py, "env", regexp.MustCompile(`\bos\s*\.\s*(?:getenv|environ\s*\.\s*(?:get|setdefault))\s*\(\s*["']` + envVar + `["']\s*,\s*` + fallbackLit)},
	{py, "default", regexp.MustCompile(`\b(?:env(?:\s*\.\s*str)?|config)\s*\(\s*["']` + envVar + `["']\s*,\s*default\s*=\s*` + fallbackLit)},
	{java, "getenv", regexp.MustCompile(`\bSystem\s*\.\s*getenv\s*\(\s*\)\s*\.\s*getOrDefault\s*\(\s*"` + envVar + `"\s*,\s*` + fallbackLit)},
	{java, "getenv", regexp.MustCompile(`\bSystem\s*\.\s*getenv\s*\(\s*"` + envVar + `"\s*\)\s*\)\s*\.\s*orElse\s*\(\s*` + fallbackLit)},
	{java, "getenv", regexp.MustCompile(`\bSystem\s*\.\s*getenv\s*\(\s*"` + envVar + `"\s*\)\s*\?:\s*` + fallbackLit)},
	{java, "getProperty", regexp.MustCompile(`\bSystem\s*\.\s*getProperty\s*\(\s*"` + envVar + `"\s*,\s*` + fallbackLit)},
	{[]lexctx.Lang{lexctx.LangGo}, "Getenv", regexp.MustCompile(`\bcmp\s*\.\s*Or\s*\(\s*os\s*\.\s*Getenv\s*\(\s*"` + envVar + `"\s*\)\s*,\s*` + fallbackLit)},
	{[]lexctx.Lang{lexctx.LangRuby}, "ENV", regexp.MustCompile(`\bENV\s*\.\s*fetch\s*\(\s*["']` + envVar + `["']\s*,\s*` + fallbackLit)},
	{[]lexctx.Lang{lexctx.LangRuby}, "ENV", regexp.MustCompile(`\bENV\s*\[\s*["']` + envVar + `["']\s*\]\s*(?:\|\||\bor\b)\s*` + fallbackLit)},
	{[]lexctx.Lang{lexctx.LangPHP}, "env", regexp.MustCompile(`\bgetenv\s*\(\s*["']` + envVar + `["']\s*\)\s*(?:\?:|\?\?)\s*` + fallbackLit)},
	{[]lexctx.Lang{lexctx.LangPHP}, "_", regexp.MustCompile(`\$_(?:ENV|SERVER)\s*\[\s*["']` + envVar + `["']\s*\]\s*\?\?\s*` + fallbackLit)},
	{[]lexctx.Lang{lexctx.LangCSharp}, "GetEnvironmentVariable", regexp.MustCompile(`\bGetEnvironmentVariable\s*\(\s*"` + envVar + `"\s*\)\s*\?\?\s*` + fallbackLit)},
	// A project's own two-argument helper: env("DB_PASSWORD", "x") (Laravel,
	// Java/Kotlin/Go/JS utilities), getEnv, envOr, getEnvOrDefault.
	{[]lexctx.Lang{lexctx.LangJavaScript, lexctx.LangPython, lexctx.LangJava, lexctx.LangKotlin, lexctx.LangGo, lexctx.LangPHP, lexctx.LangRuby, lexctx.LangCSharp}, "nv",
		regexp.MustCompile(`(?:^|[^\w.$])(?:env|getEnv|getenv|get_env|envOr|env_or|envOrDefault|getEnvOr|getEnvOrDefault|getEnvOrElse|envOrElse)\s*\(\s*["']` + envVar + `["']\s*,\s*` + fallbackLit)},
}

// credentialVar is a variable naming a credential.
var credentialVar = regexp.MustCompile(`(?i)(?:pass(?:word|wd)?$|password|passwd|pwd|secret|token|api[-_.]?key|apikey|credential|private[-_.]?key|access[-_.]?key|signing[-_.]?key)|(?:^|[_.-])KEY$|[a-z]Key$`)

// aboutCredentialVar is a variable holding something about a credential, or a
// key that is not a credential.
var aboutCredentialVar = regexp.MustCompile(`(?i)(?:url|uri|path|file|dir|name|(?:^|_)id$|header|ttl|expir|length|size|type|algo|host|port|enabled|prefix|suffix|field|param|endpoint|issuer|audience|public|cache[-_]?key|sort[-_]?key|storage[-_]?key|partition|idempotency|lookup|count|limit|timeout|minutes|seconds|hours|days|max|min|mode|version|region|format|encoding|location|provider|strategy|policy|csrf|xsrf)`)

// jsPySecretVar is a name APPCFG-006 reports in JavaScript and Python.
var jsPySecretVar = regexp.MustCompile(secretName)

// scanSecretFallbackCode reports each environment lookup for a credential
// whose default is a literal. One finding per line; the literal is never put
// in the finding.
func scanSecretFallbackCode(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if exampleFile(path) {
		return nil
	}
	r := secretFallbackRules[0]
	var masked []byte
	var out []findings.Finding
	seen := map[int]bool{}
	for _, p := range codeFallbacks {
		if !slices.Contains(p.langs, lang) || !strings.Contains(string(content), p.need) {
			continue
		}
		for _, m := range p.re.FindAllSubmatchIndex(content, -1) {
			name := string(content[m[2]:m[3]])
			if !credentialVar.MatchString(name) || aboutCredentialVar.MatchString(name) {
				continue
			}
			if (lang == lexctx.LangJavaScript || lang == lexctx.LangPython) && jsPySecretVar.MatchString(name) && isSecretName(name) {
				continue
			}
			if !fallbackValue(groupText(content, m, 2, 3, 4)) {
				continue
			}
			start := firstNonSpace(content, m[0], m[1])
			if masked == nil {
				masked = lexctx.MaskNonCode(lang, content)
			}
			if start < 0 || masked[start] != content[start] {
				continue // in a comment or a string
			}
			line := lexctx.LineForOffset(content, start)
			if seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, findings.Finding{
				RuleID:     r.id,
				Severity:   r.severity,
				Confidence: r.conf(),
				Message:    r.message + " (" + name + ")",
				Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
				Metadata:   map[string]string{"cwe": r.cwe, "language": langOf(lang, true)},
			})
		}
	}
	return out
}

// groupText is the first of the given submatch groups that matched.
func groupText(content []byte, m []int, groups ...int) string {
	for _, g := range groups {
		if m[2*g] >= 0 {
			return string(content[m[2*g]:m[2*g+1]])
		}
	}
	return ""
}

// fallbackValue reports whether a default is a literal the program would run
// with: not empty, not a reference to something else, not a placeholder.
func fallbackValue(v string) bool {
	v = strings.TrimSpace(v)
	switch {
	case v == "", strings.Contains(v, "${"), strings.Contains(v, "{{"), strings.Contains(v, "%("):
		return false
	case envName.MatchString(v):
		return false
	case strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">"):
		return false
	}
	return true
}
