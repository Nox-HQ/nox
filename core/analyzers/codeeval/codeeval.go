// Package codeeval reports code or expression text that is not a constant
// handed to an evaluator (CODEINJ-001, CWE-94).
//
// TAINT-005 reports code injection when it can trace a request value to
// eval. The RealVuln development split showed where that stops: 24 went
// unreported, nearly all one shape -- a stored "formula", "rule" or
// "expression" (a pricing rule, a scoring formula, a segment filter) run by
// new Function(`return (${formula})`), a ScriptEngine, SpEL, OGNL or MVEL.
// The text's origin is a database row or a service parameter; the hazard is
// on the line: the evaluator runs whatever the text says, and every one of
// these can reach the process (Function constructors, Runtime via SpEL's
// T(...), OGNL's @java.lang.Runtime@, script engines).
//
// So this reader states the call, not the flow: an evaluator given text that
// is not a literal. Not reported: literals, JSON.parse and
// ast.literal_eval, XPath evaluate, test, build and browser-bundle code.
package codeeval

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

// RuleID is CODEINJ-001.
const RuleID = "CODEINJ-001"

// Analyzer reports evaluators given non-constant text.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Code or an expression that is not a constant handed to an evaluator: eval, new Function, vm.run*, " +
			"Python eval/exec, a JSR-223 ScriptEngine, GroovyShell, SpEL parseExpression, OGNL, MVEL, Velocity.evaluate -- " +
			"whoever writes the text runs code in the process (CWE-94)",
		Severity: findings.SeverityHigh,
		// Medium: the evaluator and the non-constant text are read from the
		// call; whether every writer of the text is trusted is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"code-injection", "eval", "cwe-94", "owasp-a03"},
		Remediation: "Do not evaluate text as code. For formulas and rules, parse a small expression language whose " +
			"operators you define (an arithmetic parser, a JSON rule tree) and evaluate that; for SpEL use a " +
			"SimpleEvaluationContext, never StandardEvaluationContext; for scripts, run them out of process with no " +
			"credentials. Where a value is data (JSON, a number), parse it as data.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/94.html",
			"https://owasp.org/www-community/attacks/Code_Injection",
		},
		Metadata: map[string]string{"cwe": "CWE-94"},
	})
	return rs
}

// ScanArtifacts reports evaluators given non-constant text.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if specs[lang] == nil || skipped(art.Path) {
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

var operatorDirs = map[string]bool{
	"node_modules": true, "vendor": true, "dist": true, "build": true, "test": true, "tests": true, "__tests__": true,
	"spec": true, "e2e": true, "scripts": true, "tools": true, "example": true, "examples": true, "site-packages": true,
	"frontend": true, "client": true, "migration": true, "migrations": true, "fixtures": true, "testdata": true,
	"third_party": true, "public": true, "static": true, "assets": true, "webapp": true, "wwwroot": true,
}

// buildFiles evaluate the developer's own configuration.
var buildFiles = regexp.MustCompile(`(?i)(?:^|/)(?:webpack|gulpfile|gruntfile|rollup|vite|babel|jest|karma)[\w.-]*\.(?:js|ts|cjs|mjs)$`)

func skipped(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.HasSuffix(norm, ".d.ts") || strings.HasSuffix(norm, ".min.js") || source.IsTestPath(path) || buildFiles.MatchString(norm) {
		return true
	}
	segs := strings.Split(norm, "/")
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] {
			return true
		}
	}
	return false
}

// arg is a call's first argument when it is not a plain literal; an
// argument list continuing on the next line is read as non-literal.
const arg = "\\(\\s*(?:$|([^)\\s][^)]*))"

// spec is one evaluator; needs, when set, is a file-level marker that the
// call is the evaluator (a .eval on a ScriptEngine, not any object's eval).
type spec struct {
	call  *regexp.Regexp
	needs *regexp.Regexp
}

var (
	jsSpecs = []spec{
		{call: regexp.MustCompile(`(?:^|[^\w.$])eval\s*` + arg)},
		// new Function whose body is built: a template, a concatenation or a
		// name. No capture: the body is the last argument, and the pattern
		// already requires it to be built, so the first-argument literal
		// check does not apply.
		{call: regexp.MustCompile("\\bnew\\s+Function\\s*\\((?:[^)]*(?:\\$\\{|[\"'`]\\s*\\+|,\\s*[A-Za-z_$][\\w$.]*\\s*$|,\\s*[A-Za-z_$][\\w$.]*\\s*\\)|\\(\\s*[A-Za-z_$][\\w$.]*\\s*\\)))")},
		{call: regexp.MustCompile(`\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*` + arg)},
		{call: regexp.MustCompile(`\bnew\s+vm\s*\.\s*Script\s*` + arg)},
	}
	jvmSpecs = []spec{
		{call: regexp.MustCompile(`\.eval\s*` + arg), needs: regexp.MustCompile(`ScriptEngine|GroovyShell|javax\.script`)},
		{call: regexp.MustCompile(`\.parseExpression\s*` + arg), needs: regexp.MustCompile(`SpelExpressionParser|ExpressionParser|spel`)},
		{call: regexp.MustCompile(`\bOgnl\s*\.\s*(?:getValue|setValue|parseExpression)\s*` + arg)},
		{call: regexp.MustCompile(`\bMVEL\s*\.\s*(?:eval|executeExpression|compileExpression)\s*` + arg)},
		{call: regexp.MustCompile(`\.evaluate\s*` + arg), needs: regexp.MustCompile(`GroovyShell`)},
		// Velocity.evaluate(context, writer, logTag, template): the template is the fourth argument.
		{call: regexp.MustCompile(`\bVelocity\s*\.\s*evaluate\s*\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*([^)\s"][^)]*)\)`)},
	}
	pySpecs = []spec{
		{call: regexp.MustCompile(`(?:^|[^\w.])(?:eval|exec)\s*` + arg)},
		{call: regexp.MustCompile(`(?:^|[^\w.])compile\s*\(\s*([A-Za-z_][^,)]*),\s*['"][^'"]*['"]\s*,\s*['"](?:exec|eval|single)['"]`)},
	}
)

var specs = map[lexctx.Lang][]spec{
	lexctx.LangJavaScript: jsSpecs,
	lexctx.LangJava:       jvmSpecs,
	lexctx.LangKotlin:     jvmSpecs,
	lexctx.LangPython:     pySpecs,
}

var (
	// literal is an argument that is a whole string literal.
	literal = regexp.MustCompile("^(?:[rRbBuUfF]{0,2}'[^'\\n]*'|[rRbBuUfF]{0,2}\"[^\"\\n]*\"|`[^`$]*`)\\s*(?:,|$)")
	// dataParse is a line that parses data, not code.
	dataParse = regexp.MustCompile(`\bast\.literal_eval\b|\bJSON\.parse\b|\bjson\.loads?\b`)
	// minifiedLen is a line length only bundled code reaches.
	minifiedLen = 500
)

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	ss := specs[lang]
	if skipped(path) {
		return nil
	}
	text := string(content)
	lines := strings.Split(text, "\n")
	var out []findings.Finding
	for i, l := range lines {
		if len(l) > minifiedLen || comment(l) || dataParse.MatchString(l) {
			continue
		}
		for _, sp := range ss {
			loc := sp.call.FindStringSubmatchIndex(l)
			if loc == nil || (sp.needs != nil && !sp.needs.MatchString(text)) || insideString(l, loc[0]) {
				continue
			}
			if len(loc) >= 4 && loc[2] >= 0 {
				if a := strings.TrimSpace(l[loc[2]:loc[3]]); literal.MatchString(a) || allowlisted(lines, i, a) {
					continue
				}
			}
			out = append(out, finding(path, i+1, lang, strings.TrimSpace(l[loc[0]:loc[1]])))
			break
		}
	}
	return out
}

var identArg = regexp.MustCompile(`^([A-Za-z_$][\w$.]*)\s*\)?$`)

// allowlisted is an argument the three lines above (or the line itself)
// checked against literals: `if v in ("None", "True")`, `["a"].includes(v)`,
// `v === "a"`. Only those literals reach the evaluator.
func allowlisted(lines []string, i int, arg string) bool {
	m := identArg.FindStringSubmatch(arg)
	if m == nil {
		return false
	}
	v := regexp.QuoteMeta(m[1])
	check := regexp.MustCompile(`\b` + v + `\s+in\s*[(\[{]\s*["']|\[\s*["'][^\]]*\]\s*\.\s*includes\s*\(\s*` + v +
		`\s*\)|\b` + v + `\s*===?\s*["']`)
	return check.MatchString(strings.Join(lines[max(0, i-3):i+1], "\n"))
}

// insideString is a match that starts inside a string literal on the line:
// code quoting an evaluator call ("MVEL.eval(\"x\")") does not run it.
func insideString(l string, at int) bool {
	var quote byte
	for i := 0; i < at; i++ {
		c := l[i]
		switch {
		case quote != 0 && c == '\\':
			i++
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\'' || c == '`'):
			quote = c
		}
	}
	return quote != 0
}

func comment(l string) bool {
	t := strings.TrimSpace(l)
	for _, p := range []string{"//", "#", "*", "/*"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

func finding(path string, line int, lang lexctx.Lang, call string) findings.Finding {
	if len(call) > 60 {
		call = call[:60] + "..."
	}
	return findings.Finding{
		RuleID:     RuleID,
		Severity:   findings.SeverityHigh,
		Confidence: findings.ConfidenceMedium,
		Message: "Text that is not a constant is evaluated as code (" + call + "): whoever writes it runs code in the " +
			"process (CWE-94)",
		Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata: map[string]string{"cwe": "CWE-94", "language": lang.String()},
	}
}
