package ai

import (
	"bytes"
	"regexp"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// maxLogCallScan bounds the search for the parenthesis closing a log call. A
// call whose arguments run longer than this is either machine-generated or
// unbalanced, and in both cases the scan gives up and the finding is kept:
// running off the end of a 2 MB file to decide one match is not worth it, and
// keeping is the safe direction.
const maxLogCallScan = 4096

// maxDeclarationScan bounds the search for where a writer is declared.
const maxDeclarationScan = 1 << 16

// logsOnlyConstantText reports whether an AI-006 match is a log call that
// formats a constant sentence which merely contains the word "prompt" (or
// another of the rule's nouns), rather than one that logs a value.
//
// AI-006 is "prompt or LLM response logged without redaction", CWE-532. Its
// pattern anchors on a logging call and then accepts the noun anywhere in that
// call, including inside a string literal — and `print` in the call alternation
// also matches inside `Fprintf`. Nox's own CLI tripped the combination (#497):
//
//	fmt.Fprintf(os.Stderr, "this looks like CI, where nobody can approve a browser prompt.\n")
//
// which is a sentence about a *browser* prompt. The finding cannot be true
// there: a call whose arguments are all constants has no prompt to leak, so it
// is categorically wrong rather than merely low-value, and is dropped — the
// same shape as isSQLStatementExec for AI-049.
//
// The discriminator is where the value is, not what the sentence says. A leak
// needs something dynamic, and lexctx already knows which bytes of a call are
// code and which are constant text — including f-string and template-literal
// holes, which it classifies as code inside the surrounding string. So the
// match survives when either
//
//   - the matched noun is itself code (`fmt.Println(prompt)`,
//     `console.log(response.content)`), or
//   - code follows the noun inside the same call (`" + prompt)`, `{prompt}`,
//     `%s\n", userPrompt)`).
//
// Looking only after the noun is what makes the destination argument of the
// Fprint family — and any other bookkeeping argument that precedes the message,
// such as a log level — cost nothing: it sits before the sentence, so it is
// never mistaken for logged content, and no special case has to name it.
//
// A language lexctx cannot lex needs no branch of its own: Classify returns one
// all-code region for it, the noun then reads as code, and the match is kept.
// That is lexctx's graceful-degrade contract, and it means this filter can only
// ever remove matches whose text is provably constant.
//
// Text can name a value all the same: in log.info(data["prompt"]) and
// print(os.environ["OPENAI_API_KEY"]) it is the key by which the value is read. Such a
// match is kept. AI-007 uses this too; there, a value before the noun also counts, as in
// print(key, "is the api_key").
func logsOnlyConstantText(regions []lexctx.Region, content []byte, f *findings.Finding) bool {
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start || end > len(content) {
		return false
	}

	// The match ends on the last byte of the noun, so that byte's kind answers
	// "is the noun an identifier or is it text".
	if lexctx.KindAt(regions, end-1) == lexctx.KindCode {
		return false
	}

	open := codeIndexOfByte(regions, content, start, end, '(')
	if open < 0 {
		return false // no call opener in the match: not our shape, keep it
	}
	closing := matchingCloseParen(regions, content, open)
	if closing < 0 || closing <= end {
		return false
	}
	if readsByKey(regions, content, open, end) {
		return false
	}
	if f.RuleID == "AI-007" && hasCodeWordByte(regions, content, open+1, end) {
		return false
	}
	return !hasCodeWordByte(regions, content, end, closing) || formatsNumbersOnly(regions, content, open, end)
}

var (
	// keyRe is a string of one word, as a key is written.
	keyRe = regexp.MustCompile("^[\"'`][\\w.-]+[\"'`]$")
	// numberFormatRe is a printf format that writes nothing but numbers and truth values.
	numberFormatRe = regexp.MustCompile("^[\"`](?:[^%]|%%|%[-+# 0]*\\d*(?:\\.\\d+)?[dfFgGeEt])*[\"`]$")
	formatCallRe   = regexp.MustCompile(`[A-Za-z]f$`)
	intoTextRe     = regexp.MustCompile(`(?i)(?:^|\.)v?sn?print(?:f|ln)?$`)
	writeCallRe    = regexp.MustCompile(`(?:^|\.)Fprint(?:f|ln)?$`)
	writerRe       = regexp.MustCompile(`^\s*&?([A-Za-z_]\w*)\s*,`)
	// memoryWriterRe is what follows the name of a writer that keeps its text in memory.
	memoryWriterRe = regexp.MustCompile(`^\s*(?::?=\s*(?:&|new\(\s*)?|\*?\s*)(?:strings\.Builder|bytes\.(?:Buffer|NewBuffer(?:String)?))\b`)
	// declaredRe is what follows a name that is declared or set.
	declaredRe = regexp.MustCompile(`^\s*(?::?=[^=]|\*?[A-Za-z_]\w*(?:\.\w+)?\s*[,)=\n])`)
)

// readsByKey reports whether the string that ends the match is a key: one word, in a
// bracket of its own inside the call. A sentence there, as in red("no prompt given"), is
// only text.
func readsByKey(regions []lexctx.Region, content []byte, open, end int) bool {
	i := lexctx.RegionAt(regions, end-1)
	if i < 0 || !keyRe.Match(content[regions[i].Start:regions[i].End]) {
		return false
	}
	depth := 0
	for at := regions[i].Start - 1; at > open; at-- {
		if lexctx.KindAt(regions, at) != lexctx.KindCode {
			continue
		}
		switch content[at] {
		case ')', ']':
			depth++
		case '(', '[':
			if depth == 0 {
				return true
			}
			depth--
		}
	}
	return false
}

// formatsNumbersOnly reports whether the match ends in the format of a printf call that
// writes only numbers: a count of prompts is no prompt (#1520).
func formatsNumbersOnly(regions []lexctx.Region, content []byte, open, end int) bool {
	i := lexctx.RegionAt(regions, end-1)
	return i >= 0 && formatCallRe.Match(callee(content, open)) && numberFormatRe.Match(content[regions[i].Start:regions[i].End])
}

// callee returns the name of the call whose bracket is at open.
func callee(content []byte, open int) []byte {
	from := open
	for from > 0 && (isWordByte(content[from-1]) || content[from-1] == '.') {
		from--
	}
	return content[from:open]
}

// staysInMemory reports whether an AI-006 match is a call that puts a text together and
// writes it nowhere: Sprintf (#1520), or Fprintf into a strings.Builder or a bytes.Buffer
// (#1488). A Sprintf that is itself an argument may be one of a log call.
func staysInMemory(lang lexctx.Lang, content []byte, f *findings.Finding) bool {
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start || end > len(content) {
		return false
	}
	regions := lexctx.Classify(lang, content)
	open := codeIndexOfByte(regions, content, start, end, '(')
	if open < 0 {
		return false
	}
	name := callee(content, open)
	if intoTextRe.Match(name) {
		at := open - len(name) - 1
		for at >= 0 && (lexctx.KindAt(regions, at) == lexctx.KindComment || bytes.IndexByte([]byte(" \t\r\n"), content[at]) >= 0) {
			at--
		}
		return at < 0 || content[at] != '(' && content[at] != ','
	}
	if !writeCallRe.Match(name) {
		return false
	}
	m := writerRe.FindSubmatch(content[open+1 : min(open+100, len(content))])
	if m == nil {
		return false
	}
	// The writer's last declaration before the call, in the same function.
	from := max(0, open-maxDeclarationScan)
	within := content[max(from, bytes.LastIndex(content[:open], []byte("\nfunc "))):open]
	for at := len(within); ; {
		if at = bytes.LastIndex(within[:at], m[1]); at < 0 {
			return false
		}
		after := within[at+len(m[1]):]
		if at > 0 && (isWordByte(within[at-1]) || within[at-1] == '.') || len(after) == 0 || isWordByte(after[0]) {
			continue
		}
		if memoryWriterRe.Match(after) {
			return true
		}
		if declaredRe.Match(after) {
			return false
		}
	}
}

// codeIndexOfByte returns the offset of the first occurrence of b in
// content[from:to) that lies in a code region, or -1.
func codeIndexOfByte(regions []lexctx.Region, content []byte, from, to int, b byte) int {
	for i := from; i < to; i++ {
		if content[i] == b && lexctx.KindAt(regions, i) == lexctx.KindCode {
			return i
		}
	}
	return -1
}

// matchingCloseParen returns the offset of the ')' that closes the '(' at open,
// counting only parentheses in code regions so that a ')' inside a message
// string does not close the call. Returns -1 when no match is found within
// maxLogCallScan bytes.
func matchingCloseParen(regions []lexctx.Region, content []byte, open int) int {
	limit := min(open+maxLogCallScan, len(content))
	depth := 0
	for i := open; i < limit; i++ {
		if lexctx.KindAt(regions, i) != lexctx.KindCode {
			continue
		}
		switch content[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// hasCodeWordByte reports whether content[from:to) contains an identifier byte
// that sits in a code region — the evidence that a value, and not just constant
// text, is part of the call.
func hasCodeWordByte(regions []lexctx.Region, content []byte, from, to int) bool {
	for i := from; i < to; i++ {
		if !isWordByte(content[i]) {
			continue
		}
		if lexctx.KindAt(regions, i) == lexctx.KindCode {
			return true
		}
	}
	return false
}

// isWordByte reports whether b can appear in an identifier.
func isWordByte(b byte) bool {
	return b == '_' ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9')
}

var (
	logLiteral = regexp.MustCompile(`"(?:[^"\r\n\\${#]|\\[^\r\n])*"|'(?:[^'\r\n\\]|\\[^\r\n])*'`)
	logAtom    = `(?:` + logLiteral.String() + `|[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)`
	logPlus    = regexp.MustCompile(`^\s*` + logAtom + `(?:\s*\+\s*` + logAtom + `)+\s*$`)
	logDot     = regexp.MustCompile(`^\s*` + logAtom + `(?:\s*\.\s*` + logAtom + `)+\s*$`)
	logName    = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*`)
	// describes is a name that says what a value is of: provider_name, settings.model, serviceType.
	describes  = regexp.MustCompile(`(?:^|[._$])(?:name|provider|model|service|type|version|count|id|status|region)$|[a-z0-9](?:Name|Provider|Model|Service|Type|Version|Count|Id|ID|Status|Region)$`)
	credential = regexp.MustCompile(`(?i)key|token|secret|cred|pass|pwd|auth|bearer|jwt`)
)

// keyMentionInConcatenation reports whether a message only names a key: every value that is joined
// to it says by its name that it is something else (#1467).
func keyMentionInConcatenation(lang lexctx.Lang, regions []lexctx.Region, content []byte, f *findings.Finding) bool {
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= 0 || end > len(content) || lexctx.KindAt(regions, end-1) != lexctx.KindString {
		return false
	}
	open := codeIndexOfByte(regions, content, lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn), end, '(')
	if open < 0 {
		return false
	}
	closing := matchingCloseParen(regions, content, open)
	if closing < end {
		return false
	}
	call := content[open+1 : closing]
	if lang == lexctx.LangPHP && !logDot.Match(call) || lang != lexctx.LangPHP && !logPlus.Match(call) {
		return false
	}
	rest := logLiteral.ReplaceAllLiteral(call, []byte{' '})
	if lang == lexctx.LangPHP { // where the dot joins two values
		rest = bytes.ReplaceAll(rest, []byte{'.'}, []byte{' '})
	}
	names := logName.FindAll(rest, -1)
	for _, name := range names {
		if credential.Match(name) || !describes.Match(name) {
			return false
		}
	}
	return len(names) > 0
}
