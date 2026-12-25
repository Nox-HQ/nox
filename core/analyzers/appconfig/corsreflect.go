package appconfig

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// APPCFG-002, ORIGIN REFLECTION.
//
//	The response's Access-Control-Allow-Origin is the request's own Origin
//	header, read in the statement that sets it or assigned to a variable a few
//	lines above: response.setHeader("Access-Control-Allow-Origin",
//	request.getHeader("Origin")), response["Access-Control-Allow-Origin"] =
//	origin after origin = request.headers.get("origin"), header("Access-
//	Control-Allow-Origin: " . $_SERVER['HTTP_ORIGIN']). Every origin that asks
//	is the allowed one, so this is the wildcard (CWE-942) -- and worse than
//	"*", because a browser refuses credentials with "*" and sends them to a
//	reflected origin.
//
// COUNTEREXAMPLES, not reported:
//   - the origin is checked between the read and the set: membership in a
//     list or map (in, contains, includes, has, in_array, a map index), an
//     equality or prefix/suffix/regex test, or a name that says it is checked
//     (allowed, allowlist, whitelist, trusted, permitted, valid...origin);
//   - the value comes from configuration, not the request;
//   - the header is read back (getHeader("Access-Control-Allow-Origin")) or
//     named in a comment or a string;
//   - the read is more than reflectWindow lines above the set.
//
// A null or blank check is not a check: it is what every reflecting filter
// writes before echoing the value.

// reflectWindow is how many lines above the set the origin may be read.
const reflectWindow = 30

var (
	acaoNameRe = regexp.MustCompile(`(?i)Access-Control-Allow-Origin`)
	// originQuotedRe is the header's name as a read names it.
	originQuotedRe = regexp.MustCompile(`(?i)["'](?:http_)?origin["']`)
	// requestTokRe is what a read of the request contains: a quoted "origin"
	// read from configuration is not the request's.
	requestTokRe = regexp.MustCompile(`(?i)request|\breq\b|\bctx\b|\bcontext\b|header|\bMETA\b|\benv\b|\bexchange\b|param|\$_SERVER|\bquery\b`)
	// originPropRe is the Origin header read as a property:
	// req.headers.origin, ctx.request.header.origin, request.origin.
	originPropRe = regexp.MustCompile(`\b(?:req|request|ctx|context|headers?)\s*(?:\.\s*\w+\s*)*\.\s*origin\b`)
	// leadIdentRe is the variable a value starts with.
	leadIdentRe = regexp.MustCompile(`^\$?[A-Za-z_]\w*`)
	// originCheckWordRe is a name that says the origin is checked.
	originCheckWordRe = regexp.MustCompile(`(?i)allowed|allowlist|allow_list|whitelist|white_list|safelist|trusted|permitted|valid\w*origin|origin\w*valid|isAllowed`)
)

// readsOrigin reports whether text reads the request's Origin header.
func readsOrigin(text string) bool {
	return (originQuotedRe.MatchString(text) && requestTokRe.MatchString(text)) || originPropRe.MatchString(text)
}

// scanCORSExtraLang is APPCFG-002 for the languages ScanArtifacts reads
// outside scanSourceFile (C#, PHP, Ruby): the written wildcards and the
// reflected origin.
func scanCORSExtraLang(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if !hasTrigger(content) {
		return nil
	}
	out, _, seen := rulePatternFindings(path, lang, content)
	for _, f := range scanCORSReflection(path, lang, content) {
		if key := f.RuleID + ":" + strconv.Itoa(f.Location.StartLine); !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// scanCORSReflection reports Access-Control-Allow-Origin set to the request's
// Origin header.
func scanCORSReflection(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if !containsAny(content, "llow-Origin|LLOW-ORIGIN|llow-origin") {
		return nil
	}
	masked := lexctx.MaskNonCode(lang, content)
	var out []findings.Finding
	seen := map[int]bool{}
	for _, m := range acaoNameRe.FindAllIndex(content, -1) {
		value, ok := acaoValue(content, masked, m[0], m[1])
		if !ok {
			continue
		}
		line := lexctx.LineForOffset(content, m[0])
		if seen[line] || !reflected(content, masked, value, m[0]) {
			continue
		}
		seen[line] = true
		out = append(out, findings.Finding{
			RuleID:     RuleCORSAny,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message:    "Cross-origin access is granted to whatever origin asks: the request's Origin header is echoed back as Access-Control-Allow-Origin",
			Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata:   map[string]string{"cwe": "CWE-942", "language": lang.String(), "cors": "reflected-origin"},
		})
	}
	return out
}

// acaoValue finds the value a header name at [s, e) is set to. The name must
// be the whole body of a string literal (or, in a raw header line, the text
// before its colon), followed by what sets it: an argument separator, an
// index assignment, an object or array key. It returns the value's text.
func acaoValue(content, masked []byte, s, e int) (value string, ok bool) {
	if s == 0 {
		return "", false
	}
	q := content[s-1]
	if q != '"' && q != '\'' && q != '`' {
		return "", false
	}
	end := bytes.IndexByte(content[e:min(len(content), e+80)], q)
	if end < 0 {
		return "", false
	}
	closeAt := e + end
	inner := strings.TrimSpace(string(content[e:closeAt]))
	if strings.HasPrefix(inner, ":") {
		// A raw header line: "Access-Control-Allow-Origin: $origin", or the
		// value concatenated after the literal.
		if v := strings.TrimSpace(inner[1:]); v != "" {
			return strings.Trim(v, "{}#"), true // "$origin", "#{origin}", or a literal
		}
		rest := closeAt + 1
		i := skipSpace(content, rest)
		if i >= len(content) || (content[i] != '.' && content[i] != '+') || masked[i] != content[i] {
			return "", false
		}
		return valueText(content, skipSpace(content, i+1))
	}
	if inner != "" {
		return "", false
	}
	i := skipSpace(content, closeAt+1)
	if i >= len(content) || masked[i] != content[i] {
		return "", false
	}
	switch {
	case content[i] == ',', content[i] == ':':
		i++
	case content[i] == '=' && i+1 < len(content) && content[i+1] == '>':
		i += 2
	case content[i] == ']':
		j := skipSpace(content, i+1)
		if j >= len(content) || content[j] != '=' {
			return "", false
		}
		i = j + 1
	default:
		return "", false
	}
	return valueText(content, skipSpace(content, i))
}

// valueText is the expression starting at i, up to the comma, closing
// bracket, semicolon or line end that ends it at its own depth.
func valueText(content []byte, i int) (value string, ok bool) {
	depth := 0
	j := i
	for ; j < len(content) && j < i+200; j++ {
		c := content[j]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return strings.TrimSpace(string(content[i:j])), j > i
			}
			depth--
		case ',', ';', '\n':
			if depth == 0 {
				return strings.TrimSpace(string(content[i:j])), j > i
			}
		}
	}
	return strings.TrimSpace(string(content[i:j])), j > i
}

func skipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	return i
}

// reflected reports whether value, set at setAt, is the request's Origin
// header -- read in the value itself or assigned to the variable it starts
// with -- with no check of it between the read and the set.
func reflected(content, masked []byte, value string, setAt int) bool {
	winStart := lineStartBefore(content, setAt, reflectWindow)
	if readsOrigin(value) {
		return !originChecked(content, masked, "", lineStartBefore(content, setAt, 10), setAt)
	}
	name := strings.TrimPrefix(leadIdentRe.FindString(value), "$")
	if name == "" {
		return false
	}
	from := -1
	assignRe := regexp.MustCompile(`(?:^|[^\w.$])\$?` + srcfile.Quote(name) + `\s*(?::=|\?\?=|\|\|=|=)\s*([^=\n;][^\n;]*)`)
	region := content[winStart:setAt]
	for _, a := range assignRe.FindAllSubmatchIndex(region, -1) {
		if readsOrigin(string(region[a[2]:a[3]])) {
			if from < 0 {
				from = winStart + a[0]
			}
		}
	}
	if from < 0 && boundToOriginHeader(string(region), name) {
		from = winStart
	}
	if from < 0 {
		return false
	}
	return !originChecked(content, masked, name, from, setAt)
}

// boundToOriginHeader reports a parameter the framework fills from the
// Origin header: Spring @RequestHeader("Origin"), JAX-RS @HeaderParam, a
// FastAPI Header() parameter named origin.
func boundToOriginHeader(region, name string) bool {
	q := srcfile.Quote(name)
	ann := regexp.MustCompile(`@(?:RequestHeader|HeaderParam|Header)\s*\(\s*(?:(?:value|name)\s*=\s*)?"(?i:origin)"[^)]*\)\s*(?:final\s+)?[\w.<>?]+\s+` + q + `\b`)
	if ann.MatchString(region) {
		return true
	}
	return strings.EqualFold(name, "origin") && regexp.MustCompile(`\b`+q+`\s*:\s*[^=\n,)]*=\s*Header\s*\(`).MatchString(region)
}

// originChecked reports a test of the origin in [from, to): a name that says
// it is checked, or a test of the variable holding it -- or of a value derived
// from it, such as the host new URL(origin).host -- by membership, equality, a
// prefix, suffix or pattern. name is the variable ("" when the value reads the
// header itself).
func originChecked(content, masked []byte, name string, from, to int) bool {
	if from >= to {
		return false
	}
	if originCheckWordRe.Match(masked[from:to]) {
		return true
	}
	if name == "" {
		return false
	}
	region := content[from:to]
	if variableTested(region, name) {
		return true
	}
	for _, d := range derivedNames(region, name) {
		if variableTested(region, d) {
			return true
		}
	}
	return false
}

// assignAnyRe is an assignment: group 1 the variable, group 2 the value.
var assignAnyRe = regexp.MustCompile(`(?:^|[^\w.$])\$?([A-Za-z_]\w*)\s*(?::=|=)\s*([^=\n;][^\n;]*)`)

// derivedNames are the variables region assigns from an expression using name.
func derivedNames(region []byte, name string) []string {
	use := regexp.MustCompile(`\$?\b` + srcfile.Quote(name) + `\b`)
	var out []string
	for _, m := range assignAnyRe.FindAllSubmatch(region, -1) {
		if d := string(m[1]); d != name && use.Match(m[2]) {
			out = append(out, d)
		}
	}
	return out
}

// absentValue is what a presence check compares with.
var absentValue = map[string]bool{"null": true, "nil": true, "None": true, "undefined": true, `""`: true, "''": true, "``": true, "0": true, "false": true}

// variableTested reports a test of name in region.
func variableTested(region []byte, name string) bool {
	q := srcfile.Quote(name)
	v := `\$?\b` + q + `\b`
	for _, re := range []string{
		`\b` + q + `\s+(?:not\s+)?in\s+[\w(\[{]`,
		`\.\s*(?:contains|includes|has|containsKey|indexOf|include\?|member\?|key\?|Contains|ContainsKey|get|Get|fetch)\s*\(\s*` + v,
		`\b(?:in_array|array_key_exists|isset)\s*\(\s*` + v,
		`\w\s*\[\s*` + v + `\s*\]`,
		`\.\s*(?:equals|equalsIgnoreCase|Equals)\s*\(\s*` + v,
		v + `\s*\??\s*\.\s*(?:equals|equalsIgnoreCase|Equals|startsWith|endsWith|startswith|endswith|StartsWith|EndsWith|start_with\?|end_with\?|matches|match|test|HasSuffix|HasPrefix)\s*\(`,
		`\b(?:strings\s*\.\s*Has(?:Suffix|Prefix)|str_ends_with|str_starts_with|preg_match|re\s*\.\s*(?:match|fullmatch|search)|IsMatch|MatchString|matches)\s*\([^)\n]*` + v,
		`\.\s*test\s*\(\s*` + v,
		`\b(?:switch|match|case)\s*\(?\s*` + v,
	} {
		if regexp.MustCompile(re).Match(region) {
			return true
		}
	}
	// Equality with a value, not with null, undefined or an empty string.
	for _, re := range []string{
		v + `\s*(?:===?|!==?)\s*([^\s)&|;,]+)`,
		`([^\s(&|;!,]+)\s*(?:===?|!==?)\s*` + v,
	} {
		for _, m := range regexp.MustCompile(re).FindAllSubmatch(region, -1) {
			if !absentValue[strings.TrimRight(string(m[1]), ")")] {
				return true
			}
		}
	}
	return false
}

// lineStartBefore is the offset of the line n lines above the one holding at.
func lineStartBefore(content []byte, at, n int) int {
	ls := bytes.LastIndexByte(content[:at], '\n') + 1
	for k := 0; k < n && ls > 0; k++ {
		ls = bytes.LastIndexByte(content[:ls-1], '\n') + 1
	}
	return ls
}
