// Package xmlentity reports XML external entity resolution the code sets up
// itself (XXE-001, CWE-611).
//
// TAINT-010 reports XXE when a request value reaches a parse on an unhardened
// parser. The RealVuln development split showed two shapes it misses (40
// CWE-611 labels):
//
//   - Java and Kotlin: an XML parser factory (DocumentBuilderFactory,
//     SAXParserFactory, XMLInputFactory, TransformerFactory, SchemaFactory)
//     made in a file that parses with it and hardens nothing. The JDK's
//     parsers resolve external entities unless told not to, so the factory is
//     the defect whatever the document's origin; the document often arrives as
//     a service-method parameter, out of a taint engine's reach. "Hardened" is
//     the taint engine's own judgment (engine.JavaXMLHardened).
//   - JavaScript and TypeScript: a hand-written entity expander that reads a
//     file named by the document -- `<!ENTITY x SYSTEM "file:///etc/passwd">`
//     parsed with a regular expression and the SYSTEM identifier passed to
//     fs.readFile. That is external entity resolution written by hand: no XML
//     library is involved for a parser-option rule to inspect.
package xmlentity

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
	"github.com/nox-hq/nox/core/taint/engine"
)

// RuleID is XXE-001.
const RuleID = "XXE-001"

// Analyzer reports self-made external entity resolution.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "XML external entities resolved: a Java XML parser factory is made and used to parse with no hardening " +
			"(the JDK resolves external entities by default), or JavaScript code expands <!ENTITY ... SYSTEM> declarations by " +
			"reading the named file, so a document can read local files or reach internal URLs (CWE-611)",
		Severity: findings.SeverityHigh,
		// Medium: the missing hardening or the hand-written resolution is
		// read from the code; whether a caller controls the document is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"xxe", "xml", "cwe-611", "owasp-a05"},
		Remediation: "Java: disable DTDs on the factory before using it -- " +
			"setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true) for DOM and SAX, " +
			"setProperty(XMLInputFactory.SUPPORT_DTD, false) for StAX, and setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, \"\") " +
			"with ACCESS_EXTERNAL_STYLESHEET for TransformerFactory. JavaScript: do not resolve SYSTEM entities; reject a " +
			"document with a DOCTYPE, or use a parser with entity expansion off.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/611.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-611"},
	})
	return rs
}

// ScanArtifacts reports self-made external entity resolution.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if !read(lang) || skipped(art.Path, lang) {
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

func read(lang lexctx.Lang) bool {
	return lang == lexctx.LangJava || lang == lexctx.LangKotlin || lang == lexctx.LangJavaScript
}

var operatorDirs = map[string]bool{
	"cmd": true, "scripts": true, "script": true, "tools": true, "bin": true, "examples": true, "example": true,
	"docs": true, "test": true, "tests": true, "testdata": true, "fixtures": true, "__tests__": true, "e2e": true,
	"node_modules": true, "vendor": true, "third_party": true, "mocks": true, "frontend": true, "client": true,
	"build": true, "dist": true, "public": true, "static": true, "assets": true, "wwwroot": true, "bower_components": true,
}

func skipped(path string, lang lexctx.Lang) bool {
	// Not upload.ClientSide: it reads any JS under lib/ as browser code, and
	// server/src/lib/ is where the dev split's entity expanders live.
	if strings.HasSuffix(path, ".d.ts") || strings.HasSuffix(path, ".min.js") || source.IsTestPath(path) {
		return true
	}
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] {
			return true
		}
	}
	return false
}

var (
	// factoryMade is a JDK XML parser factory made in this file.
	factoryMade = regexp.MustCompile(`\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\s*\.\s*new(?:Default)?(?:NS)?(?:Instance|Factory)\s*\(|\bXMLReaderFactory\s*\.\s*createXMLReader\s*\(`)
	// parses is the file reading a document with such a parser: a factory
	// that only builds documents (newDocument()) reads nothing.
	parses = regexp.MustCompile(`\.parse\s*\(|createXMLStreamReader\s*\(|createXMLEventReader\s*\(|newTransformer\s*\(\s*new\s+(?:javax\.xml\.transform\.stream\.)?StreamSource|\.newSchema\s*\(|\.unmarshal\s*\(`)
	// buildsOnly is a factory statement that makes an empty document to write.
	buildsOnly = regexp.MustCompile(`\.newDocument\s*\(\s*\)`)
	// bundled is a document read from the application's own classpath: no
	// caller supplies it, so its entities are the application's own.
	bundled = regexp.MustCompile(`\bgetResourceAsStream\s*\(|\bClassPathResource\s*\(|\bgetResource\s*\(`)

	// entityDecl is code that handles <!ENTITY declarations: a regular
	// expression or string naming ENTITY with SYSTEM, or the literal
	// declaration.
	entityDecl = regexp.MustCompile(`<!ENTITY|!ENTITY|ENTITY\\s|ENTITY\s*\\s|\bENTITY\b[^\n]{0,80}\bSYSTEM\b|\bSYSTEM\b[^\n]{0,80}\bENTITY\b`)
	// fileRead is a file read whose path is not a literal.
	fileRead   = regexp.MustCompile(`\b(?:fs\.|fsp\.|promises\.)?(?:readFileSync|readFile)\s*\(\s*([^,)\s][^,)]*)`)
	literalArg = regexp.MustCompile("^[\"'`][^\"'`$]*[\"'`]$")
)

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	if !read(lang) || skipped(path, lang) {
		return nil
	}
	switch lang {
	case lexctx.LangJava, lexctx.LangKotlin:
		return unhardenedFactories(path, lang, content)
	case lexctx.LangJavaScript:
		return entityExpansion(path, lang, content)
	}
	return nil
}

func unhardenedFactories(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	mask := lexctx.MaskNonCode(lang, content)
	if !factoryMade.Match(mask) || !parses.Match(mask) || engine.JavaXMLHardened(content) {
		return nil
	}
	lines := strings.Split(string(mask), "\n")
	var out []findings.Finding
	for i, l := range lines {
		m := factoryMade.FindString(l)
		if m == "" {
			continue
		}
		// The factory's statement runs to its semicolon: a chain broken over
		// lines ends in .newDocument() or .parse(...) on a later line.
		stmt := statement(lines, i)
		if buildsOnly.MatchString(stmt) {
			continue
		}
		// An inline parse of a bundled resource, opened in the statement or
		// in the three lines above it (try-with-resources).
		if parses.MatchString(stmt) && bundled.MatchString(strings.Join(lines[max(0, i-3):i], "\n")+"\n"+stmt) {
			continue
		}
		kind := m[:strings.IndexAny(m, " \t.")]
		out = append(out, finding(path, i+1, lang, kind+" is made and used to parse with no hardening: the JDK resolves "+
			"external entities and loads external DTDs by default, so a document can read local files (CWE-611)"))
	}
	return out
}

// statement returns lines[i] and the lines that continue it, at most five:
// a line continues the statement while its parentheses are still open or
// when the next line starts a chained call (`.parse(...)`). Semicolons are
// not read, so Kotlin's unterminated statements end where Java's do.
func statement(lines []string, i int) string {
	depth, end := 0, i
	for {
		depth += strings.Count(lines[end], "(") - strings.Count(lines[end], ")")
		if end == len(lines)-1 || end == i+4 {
			break
		}
		if depth <= 0 && !strings.HasPrefix(strings.TrimSpace(lines[end+1]), ".") {
			break
		}
		end++
	}
	return strings.Join(lines[i:end+1], "\n")
}

func entityExpansion(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	text := string(content)
	if !entityDecl.MatchString(text) {
		return nil
	}
	// Matched on the source text, not the code mask: an expander's own
	// regular expression (/<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)">/) holds a
	// quote that a mask can read as an unterminated string.
	lines := strings.Split(text, "\n")
	var out []findings.Finding
	for i, l := range lines {
		if t := strings.TrimSpace(l); !strings.Contains(l, "readFile") || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") {
			continue
		}
		m := fileRead.FindStringSubmatch(lines[i])
		if len(m) < 2 || literalArg.MatchString(strings.TrimSpace(m[1])) {
			continue
		}
		// The read handles an entity: an ENTITY declaration is named within
		// 15 lines above it or 2 below.
		lo, hi := max(0, i-15), min(len(lines), i+3)
		if !entityDecl.MatchString(strings.Join(lines[lo:hi], "\n")) {
			continue
		}
		out = append(out, finding(path, i+1, lang, "XML entity expanded by reading the file it names: "+
			strings.TrimSpace(m[1])+" comes from a <!ENTITY ... SYSTEM> declaration, so a document can read any local file (CWE-611)"))
	}
	return out
}

func finding(path string, line int, lang lexctx.Lang, msg string) findings.Finding {
	return findings.Finding{
		RuleID:     RuleID,
		Severity:   findings.SeverityHigh,
		Confidence: findings.ConfidenceMedium,
		Message:    msg,
		Location:   findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata:   map[string]string{"cwe": "CWE-611", "language": lang.String()},
	}
}
