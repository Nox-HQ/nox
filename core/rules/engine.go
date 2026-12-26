package rules

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/nox-hq/nox/core/textual"

	"github.com/nox-hq/nox/core/findings"
)

// Engine ties a RuleSet and a MatcherRegistry together to scan file content
// and produce findings.
type Engine struct {
	rules    *RuleSet
	matchers *MatcherRegistry
	// optIn holds the IDs of OptIn rules this scan enabled. An OptIn rule not
	// in it is skipped outright, so a rule nobody enabled costs nothing.
	optIn map[string]bool
	// literals finds every plan's literals, and answers every rule's keyword
	// pre-filter, in one pass per file (see literalindex.go). Built on first
	// use, and again if rules were added since.
	literals atomic.Pointer[literalIndex]
}

// literalIndex returns the index for rules, building it when the rule set has
// grown since the last build.
func (e *Engine) literalIndex(rules []*Rule) *literalIndex {
	if x := e.literals.Load(); x != nil && x.rules == len(rules) {
		return x
	}
	x := newLiteralIndex(rules)
	e.literals.Store(x)
	return x
}

// EnableOptIn turns on the OptIn rules named in ids. IDs that name no OptIn
// rule are ignored: enabling a default rule changes nothing.
func (e *Engine) EnableOptIn(ids []string) {
	for _, id := range ids {
		if e.optIn == nil {
			e.optIn = map[string]bool{}
		}
		e.optIn[id] = true
	}
}

// NewEngine creates an Engine with the given rules and the default matcher
// registry.
func NewEngine(rules *RuleSet) *Engine {
	return &Engine{
		rules:    rules,
		matchers: NewDefaultMatcherRegistry(),
	}
}

// Rules returns the engine's RuleSet.
func (e *Engine) Rules() *RuleSet { return e.rules }

// ScanFile runs every applicable rule against the given file content and
// returns the resulting findings. A rule applies if its FilePatterns list is
// empty (matches everything) or if at least one of its patterns matches the
// supplied path using filepath.Match semantics. Binary files (containing null
// bytes in the first 512 bytes) are skipped to avoid false positives from
// compiled binaries that embed rule patterns.
func (e *Engine) ScanFile(path string, content []byte) ([]findings.Finding, error) {
	if isBinary(content) {
		return nil, nil
	}

	var out []findings.Finding

	// A lowercase copy of content, for KeywordTokens rules and for a file the
	// one pass cannot answer the keyword pre-filters for.
	var contentLower []byte
	// Lazily split lines for the comment / context precision filters.
	var lines []string
	// Lazily computed for KeywordTokens rules, which check the byte before a
	// match.
	var lineStarts []int
	// Which keywords the file contains, computed once when the first rule
	// with keywords gets that far.
	var present []bool
	// What every rule can share about this file, worked out at most once.
	var scope fileScope
	all := e.rules.Rules()
	scope.literals.index = e.literalIndex(all)
	for i, rule := range all {
		if rule.OptIn && !e.optIn[rule.ID] {
			continue
		}
		if !fileMatchesRule(path, rule) {
			continue
		}

		if len(rule.Keywords) > 0 {
			if contentLower == nil && rule.KeywordTokens {
				contentLower = bytes.ToLower(content)
			}
			if rule.KeywordTokens {
				// A Rule built directly rather than through RuleSet.Add has
				// no cached copy; lower on the fly so both paths behave
				// identically.
				kws := rule.keywordsLower
				if len(kws) != len(rule.Keywords) {
					kws = loweredKeywords(rule.Keywords)
				}
				if !containsAnyKeywordToken(contentLower, kws) {
					continue
				}
			} else {
				if present == nil {
					present = scope.literals.keywordsPresent(content)
				}
				if present == nil {
					if contentLower == nil {
						contentLower = bytes.ToLower(content)
					}
					present = scope.literals.index.keywords.present(contentLower)
				}
				if !scope.literals.index.keywords.anyPresent(present, i) {
					continue
				}
			}
		}

		matcher := e.matchers.Get(rule.MatcherType)
		if matcher == nil {
			return nil, fmt.Errorf("no matcher registered for type %q (rule %s)", rule.MatcherType, rule.ID)
		}

		var results []MatchResult
		if sm, ok := matcher.(scopedMatcher); ok {
			results = sm.matchScoped(&scope, content, rule)
		} else {
			results = matcher.Match(content, rule)
		}
		for _, mr := range results {
			if rule.KeywordTokens {
				if lineStarts == nil {
					lineStarts = computeLineStarts(content)
				}
				if !startsAtToken(content, lineStarts, mr.Line, mr.Column) {
					continue
				}
			}
			// Post-match predicate: the rule inspects its own match text and
			// vetoes it. Runs before the line-windowed filters because it is
			// the cheapest of the three and needs no line splitting.
			if rule.ValidateMatch != nil && !rule.ValidateMatch(mr.MatchText) {
				continue
			}

			// Precision filters: drop matches in comments or defensive
			// contexts when the rule opts in. Lines are computed lazily.
			if rule.IgnoreInComments || len(rule.ExcludeContextKeywords) > 0 ||
				len(rule.RequireContextKeywords) > 0 {
				if lines == nil {
					lines = splitLines(content)
				}
				if rule.IgnoreInComments && lineIsComment(lines, mr.Line) {
					continue
				}
				if len(rule.ExcludeContextKeywords) > 0 &&
					codeContextHasKeyword(lines, mr.Line, mr.Column, contextWindow, rule.ExcludeContextKeywords) {
					continue
				}
				// Positive context requirement: the vendor name must be near
				// the match, not merely somewhere in the file.
				if len(rule.RequireContextKeywords) > 0 &&
					!contextHasKeyword(lines, mr.Line, mr.Column, contextWindow, rule.RequireContextKeywords) {
					continue
				}
			}

			loc := matchLocation(path, mr)

			f := findings.Finding{
				RuleID:     rule.ID,
				Severity:   rule.Severity,
				Confidence: rule.Confidence,
				Location:   loc,
				Message:    rule.Description,
				// Per-finding copy, never the rule's shared map. Downstream
				// passes write per-finding keys (GHA context, the
				// original-severity downgrade trail), and assigning
				// rule.Metadata directly meant one finding's write mutated the
				// single shared instance and contaminated every other finding
				// of the same rule — including findings in unrelated files.
				Metadata: copyMetadata(rule.Metadata),
			}
			// A structural result was decided by PARSING the document, not by
			// matching text against a span. That difference is the whole
			// reason the structural path exists, so it travels with the
			// finding: the rule engine has no reasoning store and must not
			// grow one, and the analyzer that owns the evidence seam turns
			// this sentence into a deterministic claim.
			if mr.Structural != "" {
				if f.Metadata == nil {
					f.Metadata = map[string]string{}
				}
				f.Metadata[StructuralClaimKey] = mr.Structural
			}
			// The subject, when the rule declared one. Computed here because
			// this is where the matched text and the surrounding content are
			// both in hand; bench only ever sees findings.json.
			if kind := rule.Metadata[SubjectKindKey]; kind != "" {
				if lines == nil {
					lines = splitLines(content)
				}
				if id := subjectID(kind, mr, lines); id != "" {
					if f.Metadata == nil {
						f.Metadata = map[string]string{}
					}
					f.Metadata[SubjectIDKey] = id
				}
			}
			// Fingerprint is computed by FindingSet.Add, but we also set it
			// here so callers who do not use FindingSet still get a stable
			// fingerprint.
			f.Fingerprint = findings.ComputeFingerprint(f.RuleID, f.Location, mr.MatchText)
			// A rule that absorbed a retired ID also carries that ID's
			// identity here, so waivers written before the retirement keep
			// matching. See RetiredRule.
			if len(rule.Retires) > 0 {
				if lines == nil {
					lines = splitLines(content)
				}
				f.RetiredRuleIDs, f.AliasFingerprints = retiredIdentities(rule, lineAt(lines, mr.Line), f.Location)
			}
			fpShort := f.Fingerprint
			if len(fpShort) > 12 {
				fpShort = fpShort[:12]
			}
			f.ID = f.RuleID + "-" + fpShort

			out = append(out, f)
		}
	}
	return out, nil
}

// contextWindow is the number of lines above and below a match that
// ExcludeContextKeywords inspects for a defensive context.
const contextWindow = 4

// splitLines splits content into lines without a trailing-newline empty entry.
func splitLines(content []byte) []string {
	return strings.Split(string(content), "\n")
}

// lineAt returns the 1-based line, or "" when it is out of range.
func lineAt(lines []string, line1 int) string {
	idx := line1 - 1
	if idx < 0 || idx >= len(lines) {
		return ""
	}
	return lines[idx]
}

// commentPrefixes are the leading tokens that mark a line as a comment across
// the languages nox scans (Go, JS/TS, Python, YAML, shell, C-style).
var commentPrefixes = []string{"//", "#", "*", "/*", "<!--", ";", "--"}

// lineIsComment reports whether the 1-based line is a comment line.
func lineIsComment(lines []string, line1 int) bool {
	idx := line1 - 1
	if idx < 0 || idx >= len(lines) {
		return false
	}
	trimmed := strings.TrimSpace(lines[idx])
	for _, p := range commentPrefixes {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

// copyMetadata returns a shallow copy of a rule's metadata so each finding owns
// its own map. Returns nil for an empty source, matching the previous behaviour
// for rules that carry no metadata.
func copyMetadata(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// contextHasKeyword reports whether any keyword appears within ±window lines of
// the 1-based match line. Keywords are matched case-insensitively.
// codeContextHasKeyword is contextHasKeyword restricted to lines that are not
// wholly comments.
//
// Exclusion keywords are evidence that the surrounding CODE is defensive — a
// detector, a corpus, a guardrail. Prose is not that evidence, and honouring it
// gives the scanner a second suppression channel that leaves no trace: no
// nox:ignore, no audit trail, and no "waives X but matched no finding" when it
// goes stale.
//
// Measured on nox's own tree: a comment reading "attack payload, not tool
// metadata" silenced MCP-009 entirely, because its keyword list contains
// "payload". Anyone can disable that rule by writing an ordinary sentence near
// the code, and nothing in the output says so.
//
// Suppression by prose already exists and is audited. It is spelled
// nox:ignore.
// contextCharWindow bounds proximity in CHARACTERS, because the line window
// alone assumes a line is a short, human-authored unit of text.
//
// It is not, in the files scanners actually meet: minified JavaScript, a
// base64 blob in a JSON or YAML fixture, a generated data table. Measured
// 2026-09-11 on alexrudall/ruby-openai@v8.3.0, one VCR cassette holds a
// base64-encoded PNG on a single line of 1,087,625 characters. The word
// "maven" occurs once in that file — inside the base64 data, by coincidence —
// and being on the same physical line as everything else there, it satisfied
// SEC-505's context requirement for every 36-character run on the line: 3,040
// HIGH-severity findings out of a 4,014-finding scan, all from one line of
// test fixture data.
//
// 512 characters is generous for the thing the control is actually looking for
// — `maven_token = "..."`, or a YAML key above its value — and three orders of
// magnitude short of a blob.
const contextCharWindow = 512

// nearMatch returns the part of a context line close enough to the match to
// count as context.
//
// For the matched line itself that is the text either side of the match column.
// For a line above it is the tail, and for one below the head — the text
// nearest the match in reading order. A short line is returned whole, which is
// every ordinary case.
func nearMatch(line string, lineOffset, col1 int) string {
	if len(line) <= contextCharWindow {
		return line
	}
	switch {
	case lineOffset == 0:
		col := col1 - 1
		if col < 0 {
			col = 0
		}
		return line[max(col-contextCharWindow, 0):min(col+contextCharWindow, len(line))]
	case lineOffset < 0:
		return line[len(line)-contextCharWindow:]
	default:
		return line[:contextCharWindow]
	}
}

// keywordNear reports whether any keyword appears within the line AND character
// windows around the match. skipComment, when set, is consulted per line.
func keywordNear(lines []string, line1, col1, window int, keywords []string, skipComment, wholeToken bool) bool {
	idx := line1 - 1
	start := max(idx-window, 0)
	end := min(idx+window, len(lines)-1)
	for i := start; i <= end; i++ {
		if skipComment && lineIsComment(lines, i+1) {
			continue
		}
		lower := strings.ToLower(nearMatch(lines[i], i-idx, col1))
		for _, kw := range keywords {
			kw = strings.ToLower(kw)
			if wholeToken {
				if keywordAsToken(lower, kw) {
					return true
				}
				continue
			}
			if strings.Contains(lower, kw) {
				return true
			}
		}
	}
	return false
}

// keywordAsToken reports whether kw appears in s as a token of its own rather
// than embedded inside a longer alphanumeric run.
//
// A vendor keyword is the ONLY evidence a bare-token rule has, and plain
// substring matching let that evidence be manufactured by coincidence. SEC-533
// is gated on "ibm"; measured on the pinned corpus it produced 448 findings,
// many of them licensed by base64 in which `IBM` happens to occur -- e.g. the
// Cloudflare cookie value `...Fszr_Msw0B1.IBMki`. `lob`, `fcm`, `wise`, `heap`
// and `split` have the same problem: they are short enough to turn up inside
// random data, and then every token nearby inherits a vendor's name.
//
// A boundary here is "not a letter or digit", so `_` and `-` separate tokens:
// `posthog` still matches `posthog_api_key`, which is how these keywords are
// meant to be found. The checks are applied per end and only where the keyword
// itself is alphanumeric there, so a prefix keyword written to sit directly
// against its value -- `ghp_`, `key-`, `sk-ant-api` -- keeps matching, and so
// do the punctuation keywords `=` and `:`.
func keywordAsToken(s, kw string) bool {
	if kw == "" {
		return false
	}
	checkLeft := isAlphanumericByte(kw[0])
	checkRight := isAlphanumericByte(kw[len(kw)-1])
	// A keyword carrying a separator is a structured PREFIX, not a word:
	// `ghp_`, `key-`, `sk-ant-api`. Those are written to sit directly against
	// the value they introduce, and `sk-ant-api` runs straight into the version
	// digits of `sk-ant-api03-...`, so there is no right boundary to demand.
	// Only a bare word -- `ibm`, `posthog`, `heap` -- must end at one.
	if strings.ContainsAny(kw, "_-.:/") {
		checkRight = false
	}
	if !checkLeft && !checkRight {
		return strings.Contains(s, kw)
	}
	for from := 0; from+len(kw) <= len(s); {
		j := strings.Index(s[from:], kw)
		if j < 0 {
			return false
		}
		at := from + j
		end := at + len(kw)
		leftOK := !checkLeft || at == 0 || !isAlphanumericByte(s[at-1])
		rightOK := !checkRight || end == len(s) || !isAlphanumericByte(s[end])
		if leftOK && rightOK {
			return true
		}
		from = at + 1
	}
	return false
}

func isAlphanumericByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// codeContextHasKeyword reports whether an EXCLUDE keyword sits near the match,
// ignoring comment lines.
//
// The character bound matters more in this direction than in the positive one.
// A stray "example" in a large minified file used to suppress every real
// credential on that line, and a suppressed finding is silent by construction —
// nobody reviews what was never reported.
func codeContextHasKeyword(lines []string, line1, col1, window int, keywords []string) bool {
	// Substring matching, deliberately. This drives ExcludeContextKeywords: a
	// veto that fires too readily suppresses a finding, which is the direction
	// that cannot invent evidence. Only the POSITIVE gate below is tightened.
	return keywordNear(lines, line1, col1, window, keywords, true, false)
}

// contextHasKeyword reports whether a REQUIRED keyword sits near the match.
func contextHasKeyword(lines []string, line1, col1, window int, keywords []string) bool {
	// Whole-token matching: this is the positive evidence path, and the keyword
	// is the only thing standing between a bare token pattern and every string
	// of that length in the file.
	return keywordNear(lines, line1, col1, window, keywords, false, true)
}

// containsAnyKeywordToken is containsAnyKeyword for KeywordTokens rules: a
// keyword counts only where keywordAsToken would accept it.
func containsAnyKeywordToken(contentLower []byte, keywords [][]byte) bool {
	for _, kw := range keywords {
		for from := 0; from+len(kw) <= len(contentLower); {
			j := bytes.Index(contentLower[from:], kw)
			if j < 0 {
				break
			}
			at := from + j
			end := at + len(kw)
			if (at == 0 || !isAlphanumericByte(contentLower[at-1])) &&
				(end == len(contentLower) || !isAlphanumericByte(contentLower[end])) {
				return true
			}
			from = at + 1
		}
	}
	return false
}

// startsAtToken reports whether the match at (line, col), both 1-based, begins
// at the start of content or after a byte that is not a letter or digit.
func startsAtToken(content []byte, lineStarts []int, line, col int) bool {
	if line < 1 || line > len(lineStarts) {
		return true
	}
	at := lineStarts[line-1] + col - 1
	return at <= 0 || at > len(content) || !isAlphanumericByte(content[at-1])
}

// loweredKeywords lower-cases a rule's keywords for the pre-filter. Called
// once per rule by RuleSet.Add, never during a scan.
func loweredKeywords(keywords []string) [][]byte {
	if len(keywords) == 0 {
		return nil
	}
	out := make([][]byte, len(keywords))
	for i, kw := range keywords {
		out[i] = []byte(strings.ToLower(kw))
	}
	return out
}

// fileMatchesRule returns true if the file path matches at least one of the
// rule's FilePatterns (or all files when none are set) AND does not match any
// of the rule's IgnoreFilePatterns. Ignore patterns take precedence over
// allow patterns so well-known noisy files (lockfiles, checksums) can be
// skipped even when the include list otherwise matches.
func fileMatchesRule(path string, rule *Rule) bool {
	base := filepath.Base(path)

	for _, p := range compiledFor(rule.ignorePatterns, rule.IgnoreFilePatterns) {
		if p.matches(path, base) {
			return false
		}
	}

	if len(rule.FilePatterns) == 0 {
		return true
	}
	for _, p := range compiledFor(rule.filePatterns, rule.FilePatterns) {
		if p.matches(path, base) {
			return true
		}
	}
	return false
}

// isBinary reports whether content is binary; see textual.IsBinary, which
// the waiver parser applies to the same files.
func isBinary(content []byte) bool { return textual.IsBinary(content) }

// matchLocation converts a match into a Location that describes the span the
// match actually covers. The engine matches whole documents, so a pattern can
// legitimately span lines (a PEM block, a YAML mapping whose key and value sit
// on consecutive lines); recording EndLine == StartLine and an EndColumn past
// the end of the line hid that, and hid the cross-line false positives with
// it -- a match that had crossed into the next line was indistinguishable in
// the output from one that had not. The fingerprint reads only the start
// line, so this changes what a reader sees and nothing a baseline keys on.
func matchLocation(path string, mr MatchResult) findings.Location {
	// A trailing lookahead-emulating boundary is context the pattern had to
	// consume, not part of what it found (trailing_boundary.go).
	span := mr.MatchText[:len(mr.MatchText)-mr.TrailLen]
	// The reported span is the whole match unless the rule named an anchor
	// inside it (ReportAnchorKey), in which case the match start is moved to
	// the anchor and the line/column are re-derived from there. The match
	// itself is unchanged — only where the finding points at.
	line, col := mr.Line, mr.Column
	if mr.AnchorLen > 0 && mr.AnchorOffset >= 0 && mr.AnchorOffset+mr.AnchorLen <= len(span) {
		prefix := span[:mr.AnchorOffset]
		span = span[mr.AnchorOffset:]
		if n := strings.Count(prefix, "\n"); n > 0 {
			line += n
			col = len(prefix) - strings.LastIndexByte(prefix, '\n')
		} else {
			col += len(prefix)
		}
	}
	loc := findings.Location{
		FilePath:    path,
		StartLine:   line,
		EndLine:     line,
		StartColumn: col,
		EndColumn:   col + len(span),
	}
	if last := strings.LastIndexByte(span, '\n'); last >= 0 {
		loc.EndLine += strings.Count(span, "\n")
		loc.EndColumn = len(span) - last
	}
	return loc
}

// subjectID computes the declared subject of a match.
//
//	"value"     the matched text itself -- three unpinned roles are three
//	            subjects even though they share a block
//	"construct" the enclosing blank-line-delimited block -- two tuning
//	            parameters set on consecutive lines are one subject even
//	            though the matched text differs
//
// A blank-line block is a crude construct and deliberately so: it needs no
// parser, it is identical across the 21 languages the scanner handles, and it
// is right for the case it is declared on. A rule whose construct is not
// blank-line delimited should not declare "construct" until there is something
// better to mean.
func subjectID(kind string, mr MatchResult, lines []string) string {
	switch kind {
	case "value":
		return strings.TrimSpace(mr.MatchText)
	case "construct":
		i := mr.Line - 1
		if i < 0 || i >= len(lines) {
			return ""
		}
		for i > 0 && strings.TrimSpace(lines[i-1]) != "" {
			i--
		}
		return fmt.Sprintf("block:%d", i+1)
	}
	return ""
}
