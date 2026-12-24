// Package templates reports server-side template output that is written to
// the page without HTML escaping (XSS-001, CWE-79).
//
// WHY THIS EXISTS. Jinja, Django, EJS, JSF and Struts all escape what a
// template prints unless the template says not to. The taint engine reads
// code, so it never saw the place where the escaping is switched off: the
// template. On the RealVuln dev split, three in four reflected or stored XSS
// labels in Python and Node web apps sit on a template line, and nox reported
// none of them.
//
// WHY IT IS NOT A TAINT RULE. Most of those labels are stored XSS: a value read
// from the database (`{{ post.text | safe }}`) and printed raw. A database read
// is not a taint source, so a taint-gated rule could not reach them. What is
// certain is the template's own decision to switch escaping off; whether the
// value can carry markup is not. So the rule reports the decision, at low
// confidence, the way a reviewer would flag it.
//
// WHAT IT READS, per engine:
//
//   - Jinja, Django and Nunjucks (.html, .htm, .jinja, .jinja2, .j2): an output
//     `{{ expr | safe }}`, and every `{{ expr }}` inside an
//     `{% autoescape false %}` (or `off`) block. A .html file is read as one of
//     these only under a templates/ directory or when it contains `{%`, so an
//     Angular or Vue template's `{{ x | pipe }}` is not read as Jinja.
//   - EJS (.ejs): an unescaped output tag `<%- expr %>`.
//   - JSF, Facelets and Struts (.xhtml, .jsp, .jspx, .tag): a tag with
//     `escape="false"` or `escapeHtml="false"`; in JSP, an expression
//     `<%= ... %>` that prints a request parameter or header directly.
//
// WHAT IT LEAVES OUT, because the value is HTML the framework built, not data:
//
//   - EJS `<%- body %>` (a layout inserting the page it wraps) and
//     `<%- include(...) %>`, `partial`, `block`, `script`, `style`,
//     `defineContent`;
//
//   - Django `form|safe`, `form.<field>|safe`, `field.help_text|safe` (help text
//     the developer wrote), `csrf_token|safe`;
//
//   - a Jinja block or macro body the template itself defines: `self.name()`,
//     `super()`, `caller()`;
//
//   - a string literal marked safe, and output filtered through `escape`/`e`.
//
//   - Thymeleaf (.html, .htm, any directory): `th:utext="${expr}"`, which
//     prints its value as markup. A message key (`#{...}`, `#messages`) prints
//     text the developer wrote in a message bundle, and a string literal is
//     the developer's own markup; both are left out.
//
//   - AngularJS (.html, .htm): `ng-bind-html="expr"` only where the project's
//     scripts (.js, .mjs, .cjs, .jsx, .ts, .tsx) mark that value trusted --
//     `x = $sce.trustAsHtml(...)`, `x: $sce.trustAs($sce.HTML, ...)`, or a
//     filter that returns a trusted value and that the binding names -- or
//     switch $sce off (`$sceProvider.enabled(false)`). Otherwise AngularJS
//     sanitizes the value ($sanitize) or refuses to bind it. The value is
//     matched by the bound name's last segment across the project's scripts, a
//     heuristic: an unrelated binding of the same name is linked too.
//
//   - An application that switches escaping off for every template:
//     Jinja `Environment(autoescape=False)`, `aiohttp_jinja2.setup(...,
//     autoescape=False)`, Flask `app.jinja_env.autoescape = False`, or swig /
//     Nunjucks `autoescape: false`, read from the project's code outside
//     comments and test files. Then every `{{ expr }}` in a Jinja-syntax HTML
//     template prints raw, except a value that cannot carry markup: an id, a
//     token, a date or time, a status, a count, a number. A template with no
//     HTML tag (a mail body, a config file) is left out.
//
// KNOWN LIMITS: Vue `v-html` is not reported; most of its uses print markup
// the application built, and on the dev split none of 38 was labelled. JSP EL (`${x}` in template text, also
// unescaped) and Twig's `|raw` are not read.
package templates

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// ruleRawOutput is the one rule this analyzer emits. XSS-* is a new
// namespace: this is not a data flow (TAINT-*) but a template's own setting.
const ruleRawOutput = "XSS-001"

// Analyzer reports unescaped template output.
type Analyzer struct{}

// NewAnalyzer constructs the template analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rules this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:          ruleRawOutput,
		Version:     "1.0",
		Description: "Template prints a value without HTML escaping",
		// Medium: if the value can carry markup it is XSS, reflected or stored,
		// in every browser that renders the page.
		Severity: findings.SeverityMedium,
		// Low: the template's decision is certain, where the value comes from
		// is not. Much raw output prints HTML the application built itself.
		Confidence: findings.ConfidenceLow,
		Tags:       []string{"xss", "templates", "owasp-a03"},
		Remediation: "This template prints the value without HTML escaping, so any markup in it runs in the reader's browser. " +
			"If the value can contain anything a user wrote -- a form field, a stored comment, a profile name, a request parameter -- remove the marker " +
			"(`| safe`, `{% autoescape false %}`, `<%-`, `escape=\"false\"`, `th:utext`, `ng-bind-html`) and let the engine escape it (`th:text`, `ng-bind`). " +
			"If the value must render as HTML, sanitize it with an allow-list HTML sanitizer (bleach, nh3, DOMPurify, OWASP Java HTML Sanitizer) " +
			"where it is produced, and keep the raw output only for that sanitized field. " +
			"If the value is HTML the application itself built from fixed markup, record that with a nox:ignore comment.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-79"},
	})
	rs.Add(&rules.Rule{
		ID:          ruleCodeHTML,
		Version:     "1.0",
		Description: "HTML built in code from a value is sent as a response or written into the page without escaping",
		// Medium, as XSS-001: if the value can carry markup it runs in the
		// reader's browser.
		Severity: findings.SeverityMedium,
		// Low: the splice and the sink are read from the code; whether the
		// value can hold markup a user wrote is not.
		Confidence: findings.ConfidenceLow,
		Tags:       []string{"xss", "owasp-a03"},
		Remediation: "Do not build HTML by splicing values into strings. Render it with a template engine that escapes by default, " +
			"or escape each value where it is spliced (html.escape, markupsafe.escape, HtmlUtils.htmlEscape, Encode.forHtml, " +
			"an escapeHtml helper). In the browser, set textContent instead of innerHTML, or sanitize with DOMPurify before " +
			"innerHTML or dangerouslySetInnerHTML. If the value is HTML the application built from fixed markup, record that " +
			"with a nox:ignore comment.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/79.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-79"},
	})
	return rs
}

var (
	// Jinja/Django/Nunjucks.
	jinjaOutput        = regexp.MustCompile(`\{\{-?(.*?)-?\}\}`)
	jinjaSafeFilter    = regexp.MustCompile(`\|\s*safe\b`)
	jinjaEscapeFilter  = regexp.MustCompile(`\|\s*(?:escape|e|forceescape|striptags)\b`)
	jinjaAutoescapeOff = regexp.MustCompile(`\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}`)
	jinjaAutoescapeEnd = regexp.MustCompile(`\{%-?\s*endautoescape\s*-?%\}`)
	jinjaComment       = regexp.MustCompile(`(?s)\{#.*?#\}`)
	jinjaTag           = []byte("{%")
	// Framework-built HTML: a Django form or one of its fields, a field's help
	// text, the CSRF token.
	jinjaFrameworkHTML = regexp.MustCompile(`^(?:form(?:\.[A-Za-z_]\w*)?|[A-Za-z_]\w*\.help_text|csrf_token|csrf_input|self\.[A-Za-z_]\w*\(\)|super\(\)|caller\(\))$`)
	stringLiteral      = regexp.MustCompile(`^(?:"[^"]*"|'[^']*')$`)

	// EJS.
	// An application-wide switch that turns template escaping off: Python
	// keyword or attribute assignment, and the swig / Nunjucks option.
	pyAutoescapeOff = regexp.MustCompile(`\bautoescape\s*=\s*False\b`)
	jsAutoescapeOff = regexp.MustCompile(`\bautoescape\s*:\s*false\b`)
	pyComment       = regexp.MustCompile(`#[^\n]*`)
	jsComment       = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	htmlTag         = regexp.MustCompile(`<[A-Za-z][\w-]*[\s>/]`)
	// A value that cannot carry markup: the last name segment is an id, token,
	// date, time, status or count, or a filter turns it into a number.
	noMarkupName   = regexp.MustCompile(`(?i)(?:^|[._])(?:\w*_)?(?:id|token|csrf\w*|date|time|status|points|count)(?:\(\))?(?:\.toString\(\))?$|(?:^|[._])\w*(?:Id|Token|Date|Time|Status|Count)(?:\(\))?$|\.(?:isoformat|strftime)\(`)
	noMarkupFilter = regexp.MustCompile(`\|\s*(?:int|float|length|count|filesizeformat|default\(\s*-?\d)`)

	ejsRawOutput = regexp.MustCompile(`<%-([\s\S]*?)-?%>`)
	// Layout and partial helpers whose output is another template.
	ejsFrameworkHTML = regexp.MustCompile(`^(?:body|(?:include|partial|block|script|style|defineContent)\b.*)$`)
	// A number, or a name plus or minus a number: a loop counter when the
	// template declares that name as one.
	ejsNumber      = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
	ejsCounterExpr = regexp.MustCompile(`^([A-Za-z_]\w*)(?:\s*[+-]\s*\d+)?$`)

	// Thymeleaf and AngularJS attributes that print a value as markup. A
	// Thymeleaf message key or lookup prints bundle text, not data.
	thymeleafUtext   = regexp.MustCompile(`\b(?:th:|data-th-)utext\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	thymeleafMessage = regexp.MustCompile(`^\s*(?:#\{|\$\{\s*#messages\.)`)
	thymeleafLiteral = regexp.MustCompile(`^\s*\$\{\s*'[^']*'\s*\}\s*$`)
	ngBindHTML       = regexp.MustCompile(`\b(?:data-)?ng-bind-html\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	ngBoundName      = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*$`)
	// In the project's scripts: a value marked trusted, and $sce switched off.
	// A value marked trusted as HTML: `x = ...` or an object key `x: ...`, from
	// trustAsHtml or trustAs with the HTML context.
	sceTrusted = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*(?:=|:)\s*\$sce\s*\.\s*(?:trustAsHtml\s*\(|trustAs\s*\(\s*(?:\$sce\s*\.\s*HTML|["']html["'])\s*,)`)
	// A filter whose function returns a trusted value: the binding names the
	// filter (`post.body | unsafe`), so the filter's name counts as trusted.
	sceFilter        = regexp.MustCompile(`\.filter\s*\(\s*["']([A-Za-z_$][\w$]*)["']`)
	sceReturnTrusted = regexp.MustCompile(`return\s+\$sce\s*\.\s*(?:trustAsHtml\s*\(|trustAs\s*\(\s*(?:\$sce\s*\.\s*HTML|["']html["'])\s*,)`)
	sceDisabled      = regexp.MustCompile(`\$sceProvider\s*\.\s*enabled\s*\(\s*false\s*\)`)

	// JSF, Facelets, Struts, JSP.
	markupNoEscape = regexp.MustCompile(`\bescape(?:Html)?\s*=\s*["']false["']`)
	jspRequestExpr = regexp.MustCompile(`<%=\s*request\s*\.\s*(?:getParameter|getHeader|getQueryString|getRequestURI)\b`)
	// The same expression as the attribute of a tag that includes, imports or
	// redirects: the value names a resource and is not printed.
	jspResourceAttr = regexp.MustCompile(`<(?:c:import|c:redirect|c:url|jsp:include|jsp:forward|jsp:param)\b[^>]*?<%=\s*request\s*\.`)
)

// ScanArtifacts reports unescaped template output across discovered templates.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var bindings []ngBinding
	appOff, err := appAutoescapeOff(ctx, artifacts)
	if err != nil {
		return fs, err
	}
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		kind := templateKind(art.Path)
		code := codeLangOf(art.Path) != codeNone
		if kind == "" && !code {
			continue
		}
		content, err := files.Next(art.AbsPath)
		if err != nil {
			// An unreadable file is not a finding; discovery already surfaced it.
			continue
		}
		if kind != "" {
			for _, f := range scanTemplate(kind, art.Path, content, appOff) {
				fs.Add(f)
			}
		}
		if code {
			for _, f := range scanCodeHTML(art.Path, content) {
				fs.Add(f)
			}
		}
		if kind == "html" {
			bindings = append(bindings, ngBindings(art.Path, content)...)
		}
	}
	if len(bindings) > 0 {
		trusted, off := sceTrust(ctx, artifacts)
		for _, b := range bindings {
			if off || trusted[b.name] {
				fs.Add(finding(b.path, b.line, "angularjs",
					"AngularJS `ng-bind-html=\""+b.expr+"\"` renders a value the application marked trusted, so it is not sanitized"))
			}
		}
	}
	return fs, nil
}

// ngBinding is one `ng-bind-html` attribute: where it is, what it binds, and
// the last segment of the bound name (`vm.user.lastName` -> `lastName`).
type ngBinding struct {
	path, expr, name string
	line             int
}

// ngBindings lists a template's `ng-bind-html` attributes that bind a name.
func ngBindings(path string, content []byte) []ngBinding {
	var out []ngBinding
	text := string(content)
	for _, m := range ngBindHTML.FindAllStringSubmatchIndex(text, -1) {
		expr := attrValue(text, m)
		name := ngBoundName.FindStringSubmatch(expr)
		if name == nil {
			continue // a literal or a call: no value to trace
		}
		out = append(out, ngBinding{path: path, expr: firstLine(expr), name: name[1],
			line: 1 + strings.Count(text[:m[0]], "\n")})
	}
	return out
}

// sceTrust reads the project's scripts for the names assigned from
// $sce.trustAsHtml, and for $sce switched off.
func sceTrust(ctx context.Context, artifacts []discovery.Artifact) (map[string]bool, bool) {
	trusted := map[string]bool{}
	for _, art := range artifacts {
		if ctx.Err() != nil {
			break
		}
		switch strings.ToLower(filepath.Ext(art.Path)) {
		case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx":
		default:
			continue
		}
		content, err := os.ReadFile(art.AbsPath)
		if err != nil || !strings.Contains(string(content), "$sce") {
			continue
		}
		if sceDisabled.Match(content) {
			return trusted, true
		}
		for _, m := range sceTrusted.FindAllSubmatch(content, -1) {
			trusted[string(m[1])] = true
		}
		for _, m := range sceFilter.FindAllSubmatchIndex(content, -1) {
			// Only the function this .filter(...) call registers: from the
			// call's opening parenthesis to the one that closes it.
			if sceReturnTrusted.Match(callBody(content, strings.LastIndexByte(string(content[:m[2]]), '('))) {
				trusted[string(content[m[2]:m[3]])] = true
			}
		}
	}
	return trusted, false
}

// callBody returns content from the parenthesis at open to the one that
// closes it, or to the end when it is never closed. Parentheses inside string
// literals and comments are counted too: a heuristic bound, not a parser.
func callBody(content []byte, open int) []byte {
	depth := 0
	for i := open; i < len(content); i++ {
		switch content[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return content[open : i+1]
			}
		}
	}
	return content[open:]
}

// attrValue is the value of a double- or single-quoted attribute match.
func attrValue(text string, m []int) string {
	if m[2] >= 0 {
		return text[m[2]:m[3]]
	}
	return text[m[4]:m[5]]
}

// templateKind names the engine a path's extension belongs to, or "".
func templateKind(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jinja", ".jinja2", ".j2":
		return "jinja"
	case ".html", ".htm":
		return "html"
	case ".ejs":
		return "ejs"
	case ".xhtml", ".jsp", ".jspx", ".tag":
		return "markup"
	}
	return ""
}

// appAutoescapeOff reports where the application switches template escaping
// off for every template ("app.py:35"), or "" when it does not.
func appAutoescapeOff(ctx context.Context, artifacts []discovery.Artifact) (string, error) {
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		var on, comment *regexp.Regexp
		switch strings.ToLower(filepath.Ext(art.Path)) {
		case ".py":
			on, comment = pyAutoescapeOff, pyComment
		case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts":
			on, comment = jsAutoescapeOff, jsComment
		default:
			continue
		}
		if source.IsTestPath(art.Path) {
			continue
		}
		content, err := os.ReadFile(art.AbsPath)
		if err != nil || !strings.Contains(string(content), "autoescape") {
			continue
		}
		code := comment.ReplaceAllStringFunc(string(content), blankKeepingNewlines)
		if loc := on.FindStringIndex(code); loc != nil {
			return art.Path + ":" + strconv.Itoa(1+strings.Count(code[:loc[0]], "\n")), nil
		}
	}
	return "", nil
}

// scanTemplate returns the findings for one template. appOff names where the
// application switched escaping off for every template, or is "".
func scanTemplate(kind, path string, content []byte, appOff string) []findings.Finding {
	switch kind {
	case "html":
		out := scanMarkupAttributes(path, content)
		// Read as Jinja/Django only where it is one: see the package comment.
		slashed := "/" + filepath.ToSlash(path)
		if !strings.Contains(slashed, "/templates/") && !strings.Contains(string(content), string(jinjaTag)) {
			return out
		}
		return append(out, scanJinja(path, content, appOff)...)
	case "jinja":
		return scanJinja(path, content, appOff)
	case "ejs":
		return scanEJS(path, content)
	case "markup":
		return scanMarkup(path, content)
	}
	return nil
}

// scanMarkupAttributes reports Thymeleaf `th:utext` attributes: each prints its
// value as markup. One finding per attribute, so a template written on one
// line keeps every output apart. AngularJS `ng-bind-html` needs the project's
// scripts and is read in ScanArtifacts.
func scanMarkupAttributes(path string, content []byte) []findings.Finding {
	var out []findings.Finding
	text := string(content)
	for _, m := range thymeleafUtext.FindAllStringSubmatchIndex(text, -1) {
		expr := attrValue(text, m)
		if strings.TrimSpace(expr) == "" || thymeleafMessage.MatchString(expr) || thymeleafLiteral.MatchString(expr) {
			continue
		}
		out = append(out, finding(path, 1+strings.Count(text[:m[0]], "\n"), "thymeleaf",
			"Thymeleaf `th:utext=\""+firstLine(expr)+"\"` prints the value without HTML escaping"))
	}
	return out
}

// scanJinja reports `| safe` outputs and outputs inside an autoescape-off
// block, and, when the application switched escaping off (appOff names where),
// every output of an HTML template that can carry markup.
func scanJinja(path string, content []byte, appOff string) []findings.Finding {
	// Blank comments out, keeping their newlines so line numbers hold.
	text := jinjaComment.ReplaceAllStringFunc(string(content), blankKeepingNewlines)
	appWide := appOff != "" && htmlTag.MatchString(text)
	var out []findings.Finding
	off := false
	for i, line := range strings.Split(text, "\n") {
		// Walk the line in order: an autoescape tag changes how the outputs
		// after it on the same line are read.
		pos := 0
		reported := false
		for pos < len(line) {
			rest := line[pos:]
			onIdx := indexOf(jinjaAutoescapeOff, rest)
			endIdx := indexOf(jinjaAutoescapeEnd, rest)
			outLoc := jinjaOutput.FindStringSubmatchIndex(rest)
			outIdx := -1
			if outLoc != nil {
				outIdx = outLoc[0]
			}
			next := minNonNeg(onIdx, endIdx, outIdx)
			if next < 0 {
				break
			}
			switch next {
			case onIdx:
				off = true
				pos += onIdx + len(jinjaAutoescapeOff.FindString(rest))
			case endIdx:
				off = false
				pos += endIdx + len(jinjaAutoescapeEnd.FindString(rest))
			default:
				expr := rest[outLoc[2]:outLoc[3]]
				switch {
				case reported:
				case jinjaRaw(expr, off):
					out = append(out, finding(path, i+1, "jinja",
						"Template output `{{ "+strings.TrimSpace(expr)+" }}` is printed without HTML escaping"))
					reported = true
				case appWide && jinjaRaw(expr, true) && canCarryMarkup(expr):
					out = append(out, finding(path, i+1, "jinja",
						"Template output `{{ "+strings.TrimSpace(expr)+" }}` is printed without HTML escaping: the application switches autoescaping off ("+appOff+")"))
					reported = true
				}
				pos += outLoc[1]
			}
		}
	}
	return out
}

// jinjaRaw reports whether a `{{ expr }}` prints without escaping: marked safe,
// or inside an autoescape-off block, and not framework-built HTML.
func jinjaRaw(expr string, autoescapeOff bool) bool {
	if jinjaEscapeFilter.MatchString(expr) {
		return false
	}
	if !autoescapeOff && !jinjaSafeFilter.MatchString(expr) {
		return false
	}
	value := strings.TrimSpace(strings.SplitN(expr, "|", 2)[0])
	if value == "" || stringLiteral.MatchString(value) || jinjaFrameworkHTML.MatchString(value) {
		return false
	}
	return true
}

// canCarryMarkup reports whether an output's value could hold markup: not an
// id, token, date, time, status or count, and not filtered into a number.
func canCarryMarkup(expr string) bool {
	if noMarkupFilter.MatchString(expr) {
		return false
	}
	value := strings.TrimSpace(strings.SplitN(expr, "|", 2)[0])
	return !noMarkupName.MatchString(value)
}

// scanEJS reports `<%- expr %>` outputs that print a value.
func scanEJS(path string, content []byte) []findings.Finding {
	var out []findings.Finding
	lastLine := 0
	for _, m := range ejsRawOutput.FindAllSubmatchIndex(content, -1) {
		expr := strings.TrimSpace(string(content[m[2]:m[3]]))
		if expr == "" || ejsFrameworkHTML.MatchString(expr) || stringLiteral.MatchString(expr) ||
			ejsNumericValue(expr, content) {
			continue
		}
		line := 1 + strings.Count(string(content[:m[0]]), "\n")
		if line == lastLine {
			continue
		}
		lastLine = line
		out = append(out, finding(path, line, "ejs",
			"EJS output `<%- "+firstLine(expr)+" %>` is printed without HTML escaping"))
	}
	return out
}

// scanMarkup reports JSF/Facelets/Struts tags with escaping switched off, and
// JSP expressions that print a request value.
func scanMarkup(path string, content []byte) []findings.Finding {
	var out []findings.Finding
	for i, line := range strings.Split(string(content), "\n") {
		switch {
		case markupNoEscape.MatchString(line):
			out = append(out, finding(path, i+1, "jsf",
				"Tag output with escape=\"false\" is printed without HTML escaping"))
		case jspRequestExpr.MatchString(line) && !jspRequestOnlyNamesResource(line):
			out = append(out, finding(path, i+1, "jsp",
				"JSP expression prints a request value without HTML escaping"))
		}
	}
	return out
}

// ejsNumericValue reports whether an EJS expression can only be a number: a
// numeric literal, or a for-loop counter the template declares, plus or minus
// a number.
func ejsNumericValue(expr string, content []byte) bool {
	if ejsNumber.MatchString(expr) {
		return true
	}
	m := ejsCounterExpr.FindStringSubmatch(expr)
	if m == nil {
		return false
	}
	counter := regexp.MustCompile(`\bfor\s*\(\s*(?:var|let)?\s*` + regexp.QuoteMeta(m[1]) + `\s*=\s*\d+\s*;`)
	return counter.Match(content)
}

// jspRequestOnlyNamesResource reports whether every request expression on the
// line is the attribute of an include, import or redirect tag.
func jspRequestOnlyNamesResource(line string) bool {
	return len(jspResourceAttr.FindAllStringIndex(line, -1)) == len(jspRequestExpr.FindAllStringIndex(line, -1))
}

func finding(path string, line int, engine, msg string) findings.Finding {
	return findings.Finding{
		RuleID:     ruleRawOutput,
		Severity:   findings.SeverityMedium,
		Confidence: findings.ConfidenceLow,
		Message:    msg,
		Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata:   map[string]string{"cwe": "CWE-79", "template_engine": engine},
	}
}

func indexOf(re *regexp.Regexp, s string) int {
	if loc := re.FindStringIndex(s); loc != nil {
		return loc[0]
	}
	return -1
}

// minNonNeg returns the smallest non-negative argument, or -1.
func minNonNeg(xs ...int) int {
	best := -1
	for _, x := range xs {
		if x >= 0 && (best < 0 || x < best) {
			best = x
		}
	}
	return best
}

func blankKeepingNewlines(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return '\n'
		}
		return ' '
	}, s)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i]) + " ..."
	}
	return s
}
