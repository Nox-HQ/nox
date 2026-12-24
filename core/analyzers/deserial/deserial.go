// Package deserial reports data handed to a deserializer that can build
// arbitrary objects (DESER-001, CWE-502).
//
// TAINT-005 reports unsafe deserialization when it can trace a request value
// to the call. The RealVuln development split showed where that stops: 38
// went unreported, nearly all one shape -- bytes from a cookie, an upload, a
// stored blob or a service parameter handed to pickle.loads,
// ObjectInputStream.readObject, XStream.fromXML, SnakeYAML's Yaml.load or
// node-serialize's unserialize. These formats name the classes to build and
// run their constructors or hooks while decoding, so the data's origin does
// not change the defect: a caller who can supply the bytes runs code.
//
// So this reader states the call, not the flow: such a deserializer given a
// value that is not a literal, in a file that does not harden it -- an
// ObjectInputFilter or resolveClass override, XStream type permissions,
// SnakeYAML's SafeConstructor, a Jackson polymorphic-type validator, a
// Json.NET serialization binder, PyYAML's SafeLoader, PHP's allowed_classes.
package deserial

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

// RuleID is DESER-001.
const RuleID = "DESER-001"

// Analyzer reports unsafe deserializers given non-constant data.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "Data handed to a deserializer that builds arbitrary objects: pickle/marshal/jsonpickle, yaml.load without " +
			"a safe loader, ObjectInputStream.readObject or XMLDecoder without a class filter, XStream without type permissions, " +
			"SnakeYAML without SafeConstructor, Jackson or Json.NET with polymorphic typing, BinaryFormatter, PHP unserialize, " +
			"Ruby Marshal.load, node-serialize -- whoever supplies the bytes chooses the classes and runs code (CWE-502)",
		Severity: findings.SeverityHigh,
		// Medium: the deserializer and its missing hardening are read from
		// the code; whether a caller can supply the bytes is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"deserialization", "cwe-502", "owasp-a08"},
		Remediation: "Use a data-only format (JSON into a declared type, yaml.safe_load, SnakeYAML with SafeConstructor). " +
			"Where a native format must stay: set an ObjectInputFilter allowlist (or override resolveClass), give XStream " +
			"allowTypes, give Jackson a PolymorphicTypeValidator, give Json.NET a SerializationBinder, pass " +
			"['allowed_classes' => false] to unserialize, and sign what you store so only your own bytes are read back.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/502.html",
			"https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
		},
		Metadata: map[string]string{"cwe": "CWE-502"},
	})
	return rs
}

// ScanArtifacts reports unsafe deserializers given non-constant data.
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
	"third_party": true,
}

func skipped(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	if strings.HasSuffix(norm, ".d.ts") || strings.HasSuffix(norm, ".min.js") || source.IsTestPath(path) {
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

// arg is a call's first argument when it is not a literal; an argument
// list that continues on the next line is read as non-literal.
const arg = "\\(\\s*(?:$|([^)\\s'\"`][^)]*))"

// spec is one deserializer: the call, a file-level condition that makes it
// the unsafe kind (nil: always), and hardening that excuses it.
type spec struct {
	call *regexp.Regexp
	// needs is a file-level marker that the call is the unsafe API (a
	// readObject is only unsafe on an ObjectInputStream the file makes).
	needs *regexp.Regexp
	// fileHardened is file-level hardening; lineHardened is hardening on
	// the call or the two lines after it (an argument list).
	fileHardened, lineHardened *regexp.Regexp
}

var (
	pySafeLoader = regexp.MustCompile(`Loader\s*=\s*(?:yaml\.)?C?SafeLoader|SafeLoader|BaseLoader`)
	javaFilter   = regexp.MustCompile(`ObjectInputFilter|setObjectInputFilter|resolveClass\s*\(|ValidatingObjectInputStream|SerialKiller`)
)

var specs = map[lexctx.Lang][]spec{
	lexctx.LangPython: {
		{call: regexp.MustCompile(`\b(?:c?[Pp]ickle|dill|cloudpickle|joblib|jsonpickle|marshal|shelve|pandas|pd)\s*\.\s*(?:loads?|decode|read_pickle|Unpickler)\s*` + arg)},
		{call: regexp.MustCompile(`\byaml\s*\.\s*(?:unsafe_load|unsafe_load_all|full_load)\s*` + arg)},
		// yaml.load and yaml.load_all are VARIANT-002's (CWE-502): it resolves
		// a Loader= name the file binds to a safe loader, which a line read
		// cannot. Only load_all, which it does not match, is read here.
		{call: regexp.MustCompile(`\byaml\s*\.\s*load_all\s*` + arg), lineHardened: pySafeLoader},
	},
	lexctx.LangJavaScript: {
		{call: regexp.MustCompile(`\b(?:serialize|serializer|nodeSerialize|ns)\s*\.\s*unserialize\s*` + arg)},
		{call: regexp.MustCompile(`(?:^|[^\w.$])unserialize\s*` + arg), needs: regexp.MustCompile(`node-serialize|funcster`)},
		{call: regexp.MustCompile(`\bcryo\s*\.\s*parse\s*` + arg)},
	},
	lexctx.LangJava:   javaSpecs,
	lexctx.LangKotlin: javaSpecs,
	lexctx.LangCSharp: {
		{call: regexp.MustCompile(`\.Deserialize\s*` + arg),
			needs: regexp.MustCompile(`\b(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\b`)},
		{call: regexp.MustCompile(`\bJsonConvert\s*\.\s*DeserializeObject\s*(?:<[^>]*>)?\s*` + arg),
			needs:        regexp.MustCompile(`TypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)`),
			fileHardened: regexp.MustCompile(`SerializationBinder\s*=`)},
	},
	lexctx.LangPHP: {
		{call: regexp.MustCompile(`(?:^|[^\w>:$])unserialize\s*` + arg), lineHardened: regexp.MustCompile(`allowed_classes`)},
	},
	lexctx.LangRuby: {
		{call: regexp.MustCompile(`\bMarshal\s*\.\s*load\s*` + arg)},
		{call: regexp.MustCompile(`\b(?:YAML|Psych)\s*\.\s*unsafe_load\s*` + arg)},
		{call: regexp.MustCompile(`\bOj\s*\.\s*load\s*` + arg), lineHardened: regexp.MustCompile(`mode\s*:\s*:(?:strict|compat|json|null)`)},
	},
}

var javaSpecs = []spec{
	{call: regexp.MustCompile(`\.readObject\s*\(\s*\)`),
		// Kotlin constructs without `new`.
		needs:        regexp.MustCompile(`\b(?:java\.io\.)?ObjectInputStream\s*\(|\bXMLDecoder\s*\(`),
		fileHardened: javaFilter},
	{call: regexp.MustCompile(`\.fromXML\s*` + arg),
		needs:        regexp.MustCompile(`\bXStream\b`),
		fileHardened: regexp.MustCompile(`allowTypes|addPermission|setupDefaultSecurity|NoTypePermission|denyTypes`)},
	{call: regexp.MustCompile(`\.load(?:As|All)?\s*` + arg),
		needs:        regexp.MustCompile(`\bnew\s+(?:org\.yaml\.snakeyaml\.)?Yaml\s*\(`),
		fileHardened: regexp.MustCompile(`SafeConstructor|new\s+Constructor\s*\(\s*\w+\.class|TagInspector`)},
	{call: regexp.MustCompile(`\.readValue\s*` + arg),
		needs:        regexp.MustCompile(`enableDefaultTyping|activateDefaultTyping|DefaultTyping\.|JsonTypeInfo\.Id\.(?:MINIMAL_)?CLASS`),
		fileHardened: regexp.MustCompile(`PolymorphicTypeValidator\s*\.\s*builder|allowIfSubType|allowIfBaseType`)},
}

// prefixedLiteral is a string literal with a prefix (b'...', r"...",
// u"..."): the argument pattern already refuses a bare quote.
var prefixedLiteral = regexp.MustCompile(`^[rRbBuU]{1,2}["']`)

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
		if comment(l) {
			continue
		}
		for _, sp := range ss {
			m := sp.call.FindStringSubmatch(l)
			if len(m) == 0 || (len(m) > 1 && prefixedLiteral.MatchString(m[1])) || !applies(sp, text, lines, i) {
				continue
			}
			out = append(out, finding(path, i+1, lang, strings.TrimSpace(m[0])))
			break
		}
	}
	return out
}

func applies(sp spec, text string, lines []string, i int) bool {
	if sp.needs != nil && !sp.needs.MatchString(text) {
		return false
	}
	if sp.fileHardened != nil && sp.fileHardened.MatchString(text) {
		return false
	}
	if sp.lineHardened != nil && sp.lineHardened.MatchString(strings.Join(lines[i:min(len(lines), i+3)], "\n")) {
		return false
	}
	return true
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
		Message: "Data handed to a deserializer that builds arbitrary objects (" + call + "): whoever supplies the bytes " +
			"chooses the classes and runs code (CWE-502)",
		Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
		Metadata: map[string]string{"cwe": "CWE-502", "language": lang.String()},
	}
}
