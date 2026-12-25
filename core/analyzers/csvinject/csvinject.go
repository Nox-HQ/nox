// Package csvinject reports CSV exports that write stored text without
// neutralising it for a spreadsheet (CWE-1236).
//
// THE PROPOSITION. CSVINJ-001 claims that a function writes a cell a person
// typed -- a name, a title, an e-mail address, a note -- into a CSV that is
// served as a download, and that nothing on the way prefixes a value starting
// with =, +, - or @. Excel, LibreOffice and Sheets evaluate such a cell as a
// formula when the file is opened, so a customer who names their company
// =HYPERLINK(...) or =cmd|... acts on the computer of the employee who exports
// the list. Quoting the cell does not help: the quotes are CSV syntax, and are
// gone when the spreadsheet reads the value.
//
// WHERE IT IS REPORTED. Once per file, on the row the export writes. When the
// writing is done by a helper that is handed the rows, the finding is on the
// caller in the same file, or on the helper itself when only other files call
// it: that is where one fix covers every export.
//
// WHAT IS NOT REPORTED. An export of numbers, dates and statuses only; a
// header row; a CSV written to a local file by code that serves none; a
// function that tests for the formula characters itself, calls one that does
// (in its own file, or in another of the same language), or sets the library's
// own option.
package csvinject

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

// RuleID is CSVINJ-001.
const RuleID = "CSVINJ-001"

// Analyzer reports CSV exports that leave formulas live.
type Analyzer struct{}

// NewAnalyzer constructs the analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Rules returns the rule this analyzer can emit, for the rule catalogue.
func (a *Analyzer) Rules() *rules.RuleSet {
	rs := rules.NewRuleSet()
	rs.Add(&rules.Rule{
		ID:      RuleID,
		Version: "1.0",
		Description: "CSV export writes stored text (names, titles, notes, e-mail addresses) without neutralising a leading =, +, - or @, " +
			"so a spreadsheet runs it as a formula when the file is opened (CWE-1236)",
		Severity: findings.SeverityMedium,
		// Medium: that the cell holds text a person typed is read from its name.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"injection", "csv", "formula-injection", "cwe-1236", "owasp-a03"},
		Remediation: "Pass every text cell through one helper that prefixes a value starting with =, +, -, @, tab or carriage return with a single quote, " +
			"or turn on the library's option (csv-stringify escape_formulas, Papa Parse escapeFormulae, CsvHelper InjectionOptions.Escape). " +
			"Quoting the cell is not enough: the spreadsheet removes the quotes before it evaluates the value.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/1236.html",
			"https://owasp.org/www-community/attacks/CSV_Injection",
		},
		Metadata: map[string]string{"cwe": "CWE-1236"},
	})
	return rs
}

var (
	csvRe = regexp.MustCompile(`(?i)csv`)
	// servedRe is a CSV sent somewhere, rather than accepted by an upload.
	servedRe = regexp.MustCompile(`(?i)(?:content[-_]?type|media_?type|mimetype|produces|header|\btype|\bfile)\b[^\n;]{0,60}text/csv|data:text/csv` +
		`|\b(?:download|export|attachment|streamresource)\w*\s*\([^;{]{0,160}\.csv["']`)
	downRe = regexp.MustCompile(`(?i)text/csv|attachment`)
	// localRe opens a file on disk; php://output is the response.
	localRe = regexp.MustCompile(`\bopen\s*\(|\bFileWriter\b|\bnewBufferedWriter\b|\bos\.Create\b|\bwriteFile(?:Sync)?\b|\bcreateWriteStream\b|\bFile\.(?:open|Create|write|WriteAll\w+)\b|\bStreamWriter\s*\(\s*["']`)
	// exportNameRe is a function whose file is made to be handed out.
	exportNameRe = regexp.MustCompile(`(?i)export|download|report|csv`)
)

// ScanArtifacts reports CSV exports that leave formulas live.
func (a *Analyzer) ScanArtifacts(ctx context.Context, artifacts []discovery.Artifact) (*findings.FindingSet, error) {
	fs := findings.NewFindingSet()
	p := &project{called: map[nameKey][]*file{}}
	var files srcfile.Reader
	defer files.Close()
	for _, art := range artifacts {
		if err := ctx.Err(); err != nil {
			return fs, err
		}
		lang := lexctx.LangFromPath(art.Path)
		if writersFor(lang) == nil || source.IsTestPath(art.Path) {
			continue
		}
		raw, err := files.Next(art.AbsPath)
		if err != nil || (!csvRe.Match(raw) && !listsFormulaChars(string(raw))) || source.IsGenerated(raw) {
			continue
		}
		f := newFile(art.Path, lang, raw)
		p.files = append(p.files, f)
		p.served = p.served || servedRe.MatchString(f.view)
	}
	p.safe = findNeutralisers(p.files)
	for _, f := range p.files {
		if at, msg := f.export(p); at >= 0 {
			line := lexctx.LineForOffset(f.raw, at)
			fs.Add(findings.Finding{
				RuleID:     RuleID,
				Severity:   findings.SeverityMedium,
				Confidence: findings.ConfidenceMedium,
				Message:    msg,
				Location:   findings.Location{FilePath: f.path, StartLine: line, EndLine: line},
				Metadata:   map[string]string{"cwe": "CWE-1236", "language": f.lang.String()},
			})
		}
	}
	return fs, nil
}

const (
	exportMsg = "CSV export writes stored text without neutralising a leading =, +, - or @, so a spreadsheet runs it as a formula (CWE-1236)"
	helperMsg = "CSV helper writes the rows it is given without neutralising a leading =, +, - or @, so every export through it can carry a formula (CWE-1236)"
)

// export returns the offset and message of the file's first unsafe export, or
// -1. One that writes a file on disk is reported only when none is sent.
func (f *file) export(p *project) (at int, msg string) {
	down := downRe.MatchString(f.view)
	if (!down && !p.served) || (f.lang == lexctx.LangPython && defusedRe.MatchString(f.view)) {
		return -1, ""
	}
	at = -1
	for _, w := range f.writes() {
		fn := f.functionAt(w.at)
		facts := f.of(fn, p.safe)
		if facts == nil {
			break
		}
		if facts.local && (at >= 0 || (!down && !exportNameRe.MatchString(fn.name))) {
			continue
		}
		a, m := f.unsafe(w, fn, facts, p)
		if a >= 0 && !facts.local {
			return a, m
		}
		if a >= 0 {
			at, msg = a, m
		}
	}
	return at, msg
}

// unsafe returns where and how the row w, written by fn, is reported, or -1.
func (f *file) unsafe(w write, fn span, facts *facts, p *project) (at int, msg string) {
	if facts.neutral {
		return -1, ""
	}
	row := f.view[w.from:w.to]
	if hasTextCell(row, true) {
		return w.at, exportMsg
	}
	if len(cellRe.FindAllString(row, 2)) == 2 {
		return -1, "" // the row names its cells, and none is text
	}
	if facts.text {
		return w.at, exportMsg
	}
	if fn.name == "" {
		return -1, ""
	}
	callAt, called := f.caller(fn.name, p.safe)
	if callAt >= 0 {
		return callAt, exportMsg
	}
	if !called && takesAnyRows(f.lang, f.view[fn.start:fn.body]) && p.calledElsewhere(f, fn.name) {
		return w.at, helperMsg
	}
	return -1, ""
}

// cellRe is a field read as a whole cell: o.id, or u.getId() followed by the
// end of the cell.
var cellRe = regexp.MustCompile(`(?:\.|->)\s*[A-Za-z_]\w*(?:\(\s*\))?\s*[,\])}]`)

// builderRe is a call that returns the rows of an export.
var builderRe = regexp.MustCompile(`\b(\w*(?:[rR]ows|[rR]ecords|[eE]xport|[cC]sv|[lL]ines)\w*)\s*\(`)

// takesAnyRows reports whether a function's header takes the rows to write,
// whatever they hold. In Go the type says so: a writer of []BillingRow is the
// export of that record, not a helper.
func takesAnyRows(lang lexctx.Lang, header string) bool {
	return rowsParamRe.MatchString(header) && (lang != lexctx.LangGo || goAnyRowsRe.MatchString(header))
}

var goAnyRowsRe = regexp.MustCompile(`\[\](?:\[\]|map\b|any\b|interface\b)`)

var rowsParamRe = regexp.MustCompile(`(?i)\b(?:rows?|records?|data|lines|items|values|entries|list|table|objects|headers?|columns)\b`)

// caller finds a function of this file that hands text cells to the one called
// name. called reports whether any function of the file calls it.
func (f *file) caller(name string, safe *neutralisers) (at int, called bool) {
	known, ok := f.callers[name]
	if !ok {
		known.at = -1
		own, _ := f.declaration(name)
		for _, at := range f.calls(name) {
			if at >= own.start && at < own.end {
				continue // its own header, or a call to itself
			}
			c := f.functionAt(at)
			known.called = true
			facts := f.of(c, safe)
			if facts == nil {
				break
			}
			if !facts.neutral && (facts.text || hasTextCell(f.view[at:closing(f.code, f.arguments(at))], true)) {
				known.at = at
				break
			}
		}
		f.callers[name] = known
	}
	return known.at, known.called
}

// builtElsewhere reports whether fn takes its rows from another function of
// this file that reads text cells into them.
func (f *file) builtElsewhere(fn span) bool {
	for _, m := range builderRe.FindAllStringSubmatch(f.code[fn.body:min(fn.end, fn.body+maxBody)], -1) {
		reads, ok := f.builds[m[1]]
		if !ok {
			b, declared := f.declaration(m[1])
			reads = declared && hasTextCell(f.text(b), false)
			f.builds[m[1]] = reads
		}
		if reads {
			return true
		}
	}
	return false
}

// project is every file read, with what is asked across them.
type project struct {
	files  []*file
	safe   *neutralisers
	served bool // some file sends a CSV
	called map[nameKey][]*file
}

// calledElsewhere reports whether a file other than f calls name. Two callers
// are enough to know.
func (p *project) calledElsewhere(f *file, name string) bool {
	key := keyOf(f, name)
	callers, ok := p.called[key]
	if !ok {
		for _, other := range p.files {
			if keyOf(other, name) == key && len(other.calls(name)) > 0 {
				if callers = append(callers, other); len(callers) == 2 {
					break
				}
			}
		}
		p.called[key] = callers
	}
	return len(callers) == 2 || (len(callers) == 1 && callers[0] != f)
}

var identRe = regexp.MustCompile(`[A-Za-z_]\w*`)

// ---- text cells ----

// textWords end the name of a value a person typed.
var textWords = wordSet("name names firstname lastname fullname username displayname title email mail subject description notes note reason feedback " +
	"comment comments address remarks memo bio summary phone company nickname")

// partyWords name a record that prints as its name: a.patient, j.customer.
var partyWords = wordSet("customer client tenant vendor buyer supplier patient provider organization organisation student instructor attorney assignee owner manager")

// notText are the words before "name" that make it a program's name, not a
// person's.
var notText = wordSet("file host class field table path column simple type event model domain server key tag node package module enum method function schema bucket queue " +
	"job task index sheet template action status role state plan tier currency priority kind stage category level severity")

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

var (
	accessRe = regexp.MustCompile(`(?:\?\.|\.|->|&\.|!!?\.)\s*([A-Za-z_]\w*)`)
	ownerRe  = regexp.MustCompile(`\w+(?:\(\s*\))?\s*$`)
	keyRe    = regexp.MustCompile(`\[\s*["']([\w ]{2,40})["']\s*\]`)
	camelRe  = regexp.MustCompile(`[A-Z]+[a-z0-9]*|[a-z0-9]+`)
)

// hasTextCell reports whether s reads a value a person typed. inRow adds what
// only counts inside the row itself: a subscript, a bare record.
func hasTextCell(s string, inRow bool) bool {
	for _, m := range accessRe.FindAllStringSubmatchIndex(s, -1) {
		name := s[m[2]:m[3]]
		if textName(ownerRe.FindString(s[max(0, m[0]-60):m[0]]), name) {
			return true
		}
		rest := strings.TrimLeft(s[m[3]:], "( )?!")
		if inRow && partyWords[lastWord(name)] && !strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, "->") {
			return true
		}
	}
	if !inRow {
		return false
	}
	for _, m := range keyRe.FindAllStringSubmatch(s, -1) {
		if textName("", m[1]) {
			return true
		}
	}
	return false
}

func words(ident string) []string {
	ws := camelRe.FindAllString(ident, -1)
	for i := range ws {
		ws[i] = strings.ToLower(ws[i])
	}
	return ws
}

func lastWord(ident string) string {
	if ws := words(ident); len(ws) > 0 {
		return ws[len(ws)-1]
	}
	return ""
}

func textName(owner, ident string) bool {
	ws := words(ident)
	if len(ws) == 0 || !textWords[ws[len(ws)-1]] {
		return false
	}
	before := ""
	if len(ws) > 1 {
		before = ws[len(ws)-2]
	}
	if before == "" || before == "get" {
		before = lastWord(owner) // status.name(), getRole().getName()
	}
	return !notText[before] || !strings.HasPrefix(ws[len(ws)-1], "name")
}

func withoutComments(lang lexctx.Lang, raw []byte) string {
	out := []byte(string(raw))
	for _, r := range lexctx.Classify(lang, raw) {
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
