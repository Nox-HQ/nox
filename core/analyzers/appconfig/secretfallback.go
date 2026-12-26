package appconfig

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/findings"
)

// RuleSecretFallback (APPCFG-007) reports a secret setting in application
// configuration whose value is an environment placeholder with a literal
// default (CWE-798): `password: ${DB_PASSWORD:...}` in Spring,
// `JWT_SECRET: ${JWT_SECRET:-...}` in Compose. The placeholder reads as
// configuration taken from the environment, and the secrets rules treat it as
// a reference; the default is what the application runs with wherever the
// variable is unset, and it is in the repository. The same lookup written in
// source code is read by scanSecretFallbackCode (secretfallback_code.go). A placeholder without a
// default, with an empty one, with `:?` (Compose: the variable is required) or
// defaulting to another placeholder is not reported, nor is a setting that
// holds something about a secret rather than the secret (a TTL, a header name,
// a key-store type).
const RuleSecretFallback = "APPCFG-007"

var secretFallbackRules = []rule{{
	id: RuleSecretFallback, cwe: "CWE-798", severity: findings.SeverityMedium,
	confidence:  findings.ConfidenceMedium,
	message:     "Secret setting falls back to a literal when its environment variable is unset",
	description: "A password, secret, token, API key or credential is read from the environment with a literal default: an environment placeholder in Spring application/bootstrap configuration or a Compose file (${VAR:default}, ${VAR:-default}), or a lookup in source code (process.env.VAR || 'x', os.getenv(\"VAR\", \"x\"), getOrDefault, ENV.fetch, getenv() ?:, GetEnvironmentVariable() ??, cmp.Or)",
	remediation: "Remove the default so startup fails when the variable is missing (Spring: ${VAR}; Compose: ${VAR:?message}; in code, fail when the lookup returns nothing), and rotate the value that was committed.",
	tags:        []string{"secrets", "configuration", "owasp-a07"},
}}

var (
	// A key naming a secret, then `:` or `=`, then a placeholder up to its
	// default. Group 1 is the key, group 2 the sign before the default.
	secretFallbackLine = regexp.MustCompile(`(?i)^[ \t]*(?:-[ \t]*)?["']?([\w.-]*?(?:password|passwd|pwd|secret|token|api[-_]?key|apikey|credential|signing[-_]?key|private[-_]?key|access[-_]?key)[\w.-]*)["']?[ \t]*[:=][ \t]*["']?\$\{[ \t]*[A-Za-z_][\w.-]*[ \t]*(:?-|:)`)
	// Keys that hold something about a secret, not the secret.
	secretAboutKey = regexp.MustCompile(`(?i)(?:url|uri|path|file|dir|expir\w*|ttl|timeout|length|header|name|enabled|type|algorithm|validity|seconds|minutes|days|hours|location|endpoint|policy|prefix|cookie)$`)
)

// secretFallbackFile reports whether path is Spring application or bootstrap
// configuration, or a Compose file.
func secretFallbackFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasPrefix(base, "application") || strings.HasPrefix(base, "bootstrap"):
		return strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".properties")
	case strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose"):
		return strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")
	}
	return false
}

// scanSecretFallback reports each secret setting whose placeholder defaults to
// a literal. The literal is never put in the finding.
func scanSecretFallback(path string, content []byte) []findings.Finding {
	if !secretFallbackFile(path) || !bytes.Contains(content, []byte("${")) {
		return nil
	}
	r := secretFallbackRules[0]
	compose := strings.Contains(strings.ToLower(filepath.Base(path)), "compose")
	var out []findings.Finding
	for i, line := range strings.Split(string(content), "\n") {
		at := secretFallbackLine.FindStringSubmatchIndex(line)
		if at == nil {
			continue
		}
		key, sign := line[at[2]:at[3]], line[at[4]:at[5]]
		if secretAboutKey.MatchString(key) || !literalDefault(compose, sign, line[at[5]:]) {
			continue
		}
		out = append(out, findings.Finding{
			RuleID:     r.id,
			Severity:   r.severity,
			Confidence: r.conf(),
			Message:    r.message + " (" + key + ")",
			Location:   findings.Location{FilePath: path, StartLine: i + 1, EndLine: i + 1},
			Metadata:   map[string]string{"cwe": r.cwe},
		})
	}
	return out
}

// A placeholder inside a default, up to its own default. In Spring a "-" may be part of
// the name.
var (
	placeholderInCompose = regexp.MustCompile(`^\$\{[ \t]*[A-Za-z_]\w*[ \t]*(:?-|:)?`)
	placeholderInSpring  = regexp.MustCompile(`^\$\{[ \t]*[A-Za-z_][\w.-]*[ \t]*(:-?)?`)
)

// literalDefault reports whether the default that rest begins with is a literal. Compose
// writes ${VAR:-default} or ${VAR-default}, Spring ${VAR:default}, where a "-" is part of
// the default. A placeholder as the default counts by its own (#1522).
func literalDefault(compose bool, sign, rest string) bool {
	inside := placeholderInSpring
	if compose {
		inside = placeholderInCompose
	}
	for {
		if compose && sign == ":" || !compose && sign == "-" {
			return false // ${VAR:?message}, or no default at all
		}
		if !compose && sign == ":-" {
			rest = "-" + rest
		}
		m := inside.FindStringSubmatch(rest)
		if m == nil {
			break
		}
		sign, rest = m[1], rest[len(m[0]):]
		if sign == "" {
			return false
		}
	}
	value, _, _ := strings.Cut(rest, "}")
	value = strings.TrimSpace(value)
	return value != "" && value != `""` && value != "''" && value != `\"\"` && !strings.HasPrefix(value, "?")
}
