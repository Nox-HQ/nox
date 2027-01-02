// Package filectl reports a file written under a name the function was handed
// (CWE-73, external control of file name or path).
//
// THE PROPOSITION. FILEPATH-001 claims that inside one function
//
//	a file is created, overwritten or appended to at a path built from a base
//	directory the function owns -- a constant, a field, a configured root, a
//	literal -- and a name that came from outside the function: one of its
//	parameters (or a property of one, such as dto.memoName or the upload's
//	file.originalname), or a value read from the request,
//
// and nothing in the function reduces that name to a leaf (basename,
// getFileName, secure_filename, a character allowlist) or checks that the
// resolved path stays under the base (normalize + startsWith, path.relative,
// realpath, filepath.IsLocal). A name of "../../app/config.js" -- or an
// upload named that way -- then writes outside the directory the code meant
// to confine it to: it overwrites code, configuration or another tenant's
// files.
//
// WHERE THE NAME COMES FROM. The claim is about the function, not a proven
// flow: a service method that joins its fileName parameter onto its export
// directory lets every caller choose the file, and the request handler that
// calls it is usually one file away, which a per-function reader does not
// follow. The base must be the function's own -- when the directory is a
// parameter too (a helper such as writeTo(dir, name)), the function confines
// nothing and is not reported.
//
// WHAT IS NOT REPORTED. A name that is an identifier rather than a file name:
// a parameter typed as a number, UUID, boolean, date or enum, or named like
// one (id, orgId, key, hash, uuid, count, version), and a name passed through
// a call (a hash, an encoder, Sprintf) before the join; a name mixed with a
// generated value (randomUUID, Date.now, nanoid). A whole path handed in as a
// parameter (no base to escape). Any leaf or containment check anywhere in the
// function. Tests, generated files, client code, and command-line tools,
// examples, scripts and experiments (cmd/, examples/, scripts/, tools/,
// bench/, experiments/), where the operator chooses the file on purpose.
package filectl

import (
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/analyzers/upload"
	"github.com/nox-hq/nox/core/discovery"
	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
	"github.com/nox-hq/nox/core/srcfile"
)

// RuleID is FILEPATH-001.
const RuleID = "FILEPATH-001"

// Analyzer reports files written under a name the function was handed.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "External control of a written file's name: a function writes a file under its own base directory joined with a name it was handed " +
			"-- a parameter, a request field or the uploaded file's client-side name -- and never reduces the name to a leaf or checks the path stays " +
			"under the base, so a name containing ../ writes outside the directory (CWE-73)",
		Severity: findings.SeverityMedium,
		// Medium: the join, the write and the missing check are read from one
		// function; whether every caller passes a trusted name is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"path-traversal", "file-write", "cwe-73", "cwe-22", "owasp-a01"},
		Remediation: "Do not use a caller's name as a file name. Store under a server-generated name (a UUID) and keep the caller's name as data, " +
			"or reduce it to a leaf (path.basename, Paths.get(name).getFileName(), secure_filename, Path.GetFileName, filepath.Base) and reject " +
			"anything outside a character allowlist; then resolve the full path and check it is still under the base directory " +
			"(normalize().startsWith(base), path.relative(base, p) not starting with .., filepath.IsLocal) before writing.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/73.html",
			"https://cwe.mitre.org/data/definitions/22.html",
			"https://owasp.org/www-community/attacks/Path_Traversal",
		},
		Metadata: map[string]string{"cwe": "CWE-73"},
	})
	return rs
}

// ScanArtifacts reports files written under a handed-in name.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if specFor(lang) == nil || strings.HasSuffix(art.Path, ".d.ts") || source.IsTestPath(art.Path) {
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

// operatorDirs hold code an operator runs on purpose: a CLI writing the file
// its user named is doing its job.
var operatorDirs = map[string]bool{
	"cmd": true, "examples": true, "example": true, "scripts": true, "script": true, "tools": true,
	"bench": true, "benchmark": true, "benchmarks": true, "docs": true, "migrations": true, "seeds": true, "seed": true,
	"experiments": true, "experiment": true, "test": true, "tests": true, "testing": true, "testdata": true, "testutil": true,
	"gittest": true, "fixtures": true, "__tests__": true, "e2e": true,
}

func operatorPath(path string) bool {
	segs := strings.Split(strings.ToLower(strings.ReplaceAll(path, "\\", "/")), "/")
	for _, s := range segs[:len(segs)-1] {
		if operatorDirs[s] {
			return true
		}
	}
	return false
}

// ScanFile returns the findings in one source file.
func ScanFile(path string, lang lexctx.Lang, content []byte) []findings.Finding {
	sp := specFor(lang)
	if sp == nil || operatorPath(path) || upload.ClientSide(path, lang) || !sp.pre.Match(content) {
		return nil
	}
	code := string(lexctx.MaskNonCode(lang, content))
	text := commentsBlanked(lang, content)
	fns := sp.functions(code)
	if len(fns) == 0 {
		return nil
	}
	type hit struct {
		at   int
		name string
	}
	var hits []hit
	for _, w := range sp.writes {
		for _, m := range w.re.FindAllStringIndex(code, -1) {
			at := m[0]
			encl := enclosing(fns, at)
			if len(encl) == 0 {
				continue
			}
			outer := encl[len(encl)-1]
			call := callAt(code, text, m, w)
			if call.path == "" || (w.mode != nil && !opensForWriting(w.mode, call.full)) || (w.pathOnly && literalArg.MatchString(call.path)) {
				continue
			}
			params := map[string]bool{}
			for _, f := range encl {
				for n := range f.params {
					params[n] = true
				}
			}
			end := min(call.end, len(code))
			if guardRe.MatchString(text[outer.start:end]) {
				continue
			}
			r := &resolver{sp: sp, code: code, from: outer.start, upTo: at, params: params}
			var name string
			if w.pair {
				name = r.leafOf(call.base, call.leaves, nil)
			} else {
				name = r.handed(call.path, 0, nil)
			}
			if name != "" {
				hits = append(hits, hit{at: at, name: name})
			}
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].at < hits[j].at })
	var out []findings.Finding
	seen := map[int]bool{}
	for _, h := range hits {
		line := lexctx.LineForOffset(content, h.at)
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, findings.Finding{
			RuleID:     RuleID,
			Severity:   findings.SeverityMedium,
			Confidence: findings.ConfidenceMedium,
			Message: "File written under a name the function was handed: " + h.name + " is joined onto the function's base directory and written " +
				"with no leaf or containment check, so a name containing ../ writes outside that directory (CWE-73)",
			Location: findings.Location{FilePath: path, StartLine: line, EndLine: line},
			Metadata: map[string]string{"cwe": "CWE-73", "language": lang.String(), "name": h.name},
		})
	}
	return out
}

// literalArg is a string literal, plain or interpolated.
var literalArg = regexp.MustCompile("^\\s*[fbrFBRu$@]{0,2}[\"'`]")

// opensForWriting reports whether an argument after the path sets a write
// mode: open(p, "w"), fopen($p, 'a'), os.OpenFile(p, os.O_CREATE|...).
func opensForWriting(mode *regexp.Regexp, full string) bool {
	open := strings.IndexByte(full, '(')
	if open < 0 || !strings.HasSuffix(full, ")") {
		return false
	}
	args := splitTop(full[open+1 : len(full)-1])
	for _, a := range args[min(1, len(args)):] {
		if mode.MatchString(strings.TrimSpace(a)) {
			return true
		}
	}
	return false
}

// commentsBlanked is content with comments blanked and strings kept: a guard
// is often a literal (includes('..'), a regex allowlist).
func commentsBlanked(lang lexctx.Lang, content []byte) string {
	out := []byte(string(content))
	for _, r := range lexctx.Classify(lang, content) {
		if r.Kind != lexctx.KindComment {
			continue
		}
		for i := r.Start; i < r.End && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	return string(out)
}

// guardRe is a leaf or containment check, or a sanitizer, anywhere before the
// write. One is enough: the reader does not prove which name it checks.
var guardRe = regexp.MustCompile(`basename|getFileName\s*\(\s*\)|GetFileName|secure_filename|[sS]anitiz|safe_?[nN]ame|[sS]afe[A-Z]\w*Name|slugify|` +
	`(?i:startswith)\s*\(|HasPrefix\s*\(|\.relative\s*\(|relative_to\s*\(|is_relative_to|realpath|getCanonical|toRealPath|GetFullPath|` +
	`filepath\.(?:Rel|Base|IsLocal)|\bIsLocal\s*\(|FilenameUtils\.getName|['"]\.\.(?:/|\\\\)?['"]|\[\^|preg_replace|re\.sub\s*\(|\bgsub\b|\.matches\s*\(|` +
	`preg_match|IsMatch\s*\(|\.test\s*\(|re\.(?:match|fullmatch)\s*\(|=~|[iI]sValid\w*(?:Name|Path)|[vV]alidate\w*(?:Name|Path)|` +
	`(?:assert|ensure|check)\w*(?:Inside|Within|Contained|Safe|Under)|[iI]s(?:Safe|Inside|Within|Contained)\w*\s*\(|GetInvalidFileNameChars`)

// fn is one function: where its body runs and the names it was handed.
type fn struct {
	start, end int
	params     map[string]bool
}

// enclosing returns the functions containing at, innermost first.
func enclosing(fns []fn, at int) []fn {
	var out []fn
	for _, f := range fns {
		if f.start <= at && at < f.end {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].end-out[i].start < out[j].end-out[j].start })
	return out
}

// call is one write: the path argument (or, for a directory+name pair, the
// two parts), the call's text and where its statement ends.
type call struct {
	path   string
	base   string
	leaves []string
	full   string
	end    int
}

func callAt(code, text string, m []int, w write) call {
	if w.arg < 0 {
		// receiver form: File(x).writeText(...), Path(x).write_text(...)
		recv := receiverBefore(code, m[0])
		cl := matchClose(code, m[1]-1, '(', ')')
		if cl < 0 {
			cl = m[1]
		}
		return call{path: recv, full: text[m[0]:min(cl+1, len(text))], end: cl + 1}
	}
	open := m[1] - 1
	cl := matchClose(code, open, '(', ')')
	if cl < 0 {
		return call{}
	}
	args := splitTop(code[open+1 : cl])
	c := call{full: text[m[0] : cl+1], end: cl + 1}
	if w.pair {
		if len(args) < 2 {
			return call{}
		}
		c.base, c.leaves, c.path = args[0], args[1:2], args[1]
		return c
	}
	if len(args) <= w.arg {
		return call{}
	}
	c.path = args[w.arg]
	return c
}

// receiverBefore returns the expression a method is called on: for
// `File(dir, name).writeText(` it is `File(dir, name)`.
func receiverBefore(code string, at int) string {
	i := at - 1
	for i >= 0 && (code[i] == ' ' || code[i] == '\t') {
		i--
	}
	if i >= 0 && code[i] == '.' {
		i--
	}
	end := i + 1
	depth := 0
	for ; i >= 0; i-- {
		c := code[i]
		switch {
		case c == ')' || c == ']':
			depth++
		case c == '(' || c == '[':
			if depth == 0 {
				return strings.TrimSpace(code[i+1 : end])
			}
			depth--
		case depth > 0:
		case c == '.' || c == '_' || c == '$' || isAlnum(c):
		default:
			return strings.TrimSpace(code[i+1 : end])
		}
	}
	return strings.TrimSpace(code[:end])
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// matchClose returns the index of the bracket closing the one at open.
func matchClose(s string, open int, o, c byte) int {
	if open < 0 || open >= len(s) || s[open] != o {
		return -1
	}
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case o:
			depth++
		case c:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// splitTop splits argument text at top-level commas.
func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if t := strings.TrimSpace(s[start:]); t != "" {
		out = append(out, t)
	}
	return out
}
