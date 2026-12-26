package ai

import (
	"bytes"
	"strings"

	"github.com/nox-hq/nox-core/evidence"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// maxLogCallScan bounds the search for the parenthesis closing a log call. A
// call whose arguments run longer than this is either machine-generated or
// unbalanced, and in both cases the scan gives up and the finding is kept:
// running off the end of a 2 MB file to decide one match is not worth it, and
// keeping is the safe direction.
const maxLogCallScan = 4096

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
func logsOnlyConstantText(lang lexctx.Lang, content []byte, f *findings.Finding) bool {
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start || end > len(content) {
		return false
	}

	regions := lexctx.Classify(lang, content)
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
	return !hasCodeWordByte(regions, content, end, closing)
}

// writesToMemoryBuffer reports whether an AI-006 match is a Go formatting call
// whose destination is an in-memory buffer, and if so the strength of that
// evidence.
//
// AI-006 is "prompt or LLM response logged without redaction" (CWE-532). The
// rule anchors on a logging call name and then accepts the noun anywhere in
// that call, so a prompt COMPOSED in memory trips it (#497 fixed the
// constant-message shape, this is the in-memory writer):
//
//	var b strings.Builder
//	fmt.Fprintf(&b, "Original prompt:\n%s\n\n", c.UserPrompt)
//
// `print` matches inside `Fprintf`, and the Fprint family takes its
// DESTINATION as the first argument rather than being a log call at all. A
// strings.Builder or a bytes.Buffer keeps the text in the process: the call
// formats a string, it does not log one, so the finding is categorically wrong.
//
// Only a destination that is provably one of those two buffer types refutes,
// and the basis of the proof picks the evidence kind:
//
//   - the argument itself constructs the buffer (`&bytes.Buffer{}`,
//     `new(bytes.Buffer)`) — a property of the call as written, so static;
//   - the argument is a variable whose declared type in this file is one of
//     those buffers (`var b strings.Builder`, `b *strings.Builder`) — read off
//     a declaration elsewhere in the file, so weaker.
//
// Everything else keeps reporting: os.Stdout, os.Stderr, a log.Logger, an
// io.Writer parameter, a name this file does not declare. Refuting drops a
// finding, and "the destination is not provably a buffer" is not "there is
// nothing logged here".
func writesToMemoryBuffer(lang lexctx.Lang, content []byte, f *findings.Finding) (evidence.Kind, bool) {
	start := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	end := lexctx.LineColToOffset(content, f.Location.EndLine, f.Location.EndColumn)
	if end <= start || end > len(content) {
		return evidence.KindHeuristic, false
	}
	regions := lexctx.Classify(lang, content)
	open := codeIndexOfByte(regions, content, start, end, '(')
	if open < 0 || !isFprintCall(regions, content, open) {
		return evidence.KindHeuristic, false
	}
	dest := firstCallArgument(regions, content, open)
	if dest == "" {
		return evidence.KindHeuristic, false
	}
	if constructsBuffer(dest) {
		return evidence.KindStatic, true
	}
	if name := bufferVariableName(dest); name != "" && declaresBufferType(regions, content, name) {
		return evidence.KindHeuristic, true
	}
	return evidence.KindHeuristic, false
}

// isFprintCall reports whether the '(' at open belongs to the Go Fprint family
// — the only prints whose first argument is a destination instead of a message.
// The call name is read backwards from the paren, because the rule's match
// starts inside it (`Fprintf` matched by the `print` alternative).
func isFprintCall(regions []lexctx.Region, content []byte, open int) bool {
	name := callNameBefore(regions, content, open)
	switch name[strings.LastIndexByte(name, '.')+1:] {
	case "Fprint", "Fprintf", "Fprintln":
		return true
	}
	return false
}

// callNameBefore returns the (possibly package-qualified) identifier that ends
// immediately before offset to, or "" when there is none in code.
func callNameBefore(regions []lexctx.Region, content []byte, to int) string {
	i := to
	for i > 0 {
		b := content[i-1]
		if !isWordByte(b) && b != '.' {
			break
		}
		if lexctx.KindAt(regions, i-1) != lexctx.KindCode {
			break
		}
		i--
	}
	return string(content[i:to])
}

// firstCallArgument returns the text of the first argument of the call whose
// '(' is at open, whitespace-trimmed, or "" when the call cannot be read: an
// argument that runs past maxLogCallScan, or a call that never closes.
func firstCallArgument(regions []lexctx.Region, content []byte, open int) string {
	limit := min(open+maxLogCallScan, len(content))
	depth, argStart, argEnd := 0, -1, -1
	for i := open + 1; i < limit; i++ {
		if lexctx.KindAt(regions, i) != lexctx.KindCode {
			continue
		}
		switch content[i] {
		case '(':
			depth++
		case '[':
			depth++
		case '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				argEnd = i // the call closes before any comma
				return trimArgument(content, argStart, argEnd)
			}
			depth--
		case ',':
			if depth == 0 {
				return trimArgument(content, argStart, i)
			}
		}
		if argStart < 0 && !isSpaceByte(content[i]) {
			argStart = i
		}
	}
	return ""
}

// trimArgument returns content[from:to) with surrounding whitespace and any
// leading newlines removed, or "" when nothing is left.
func trimArgument(content []byte, from, to int) string {
	if from < 0 || to <= from {
		return ""
	}
	for from < to && isSpaceByte(content[from]) {
		from++
	}
	for to > from && isSpaceByte(content[to-1]) {
		to--
	}
	return string(content[from:to])
}

// isSpaceByte reports whether b is whitespace in the languages Nox scans.
func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// bufferExpressions are the destinations that construct an in-memory buffer in
// the call itself, with whitespace removed so `&bytes.Buffer{ }` matches too.
var bufferExpressions = []string{
	"strings.Builder{}",
	"bytes.Buffer{}",
	"new(strings.Builder)",
	"new(bytes.Buffer)",
}

// constructsBuffer reports whether the destination expression builds an
// in-memory buffer on the spot.
func constructsBuffer(dest string) bool {
	norm := strings.TrimPrefix(strings.Join(strings.Fields(dest), ""), "&")
	for _, e := range bufferExpressions {
		if norm == e {
			return true
		}
	}
	return false
}

// bufferVariableName returns the identifier the destination refers to (`buf`
// for `buf`, `&buf`), or "" for anything else — a package-qualified name, a
// field, a call. Only a bare name can be resolved to a declaration.
func bufferVariableName(dest string) string {
	name := strings.TrimPrefix(strings.TrimSpace(dest), "&")
	if name == "" {
		return ""
	}
	for i := 0; i < len(name); i++ {
		if !isWordByte(name[i]) {
			return ""
		}
	}
	return name
}

// declaresBufferType reports whether this file declares name with one of the
// two in-memory buffer types, as a var, a short declaration, a parameter or a
// struct field. The type token must sit in code so that a comment or a string
// mentioning the type cannot pass for a declaration.
func declaresBufferType(regions []lexctx.Region, content []byte, name string) bool {
	for _, typ := range []string{"strings.Builder", "bytes.Buffer"} {
		for offset := 0; ; {
			i := bytes.Index(content[offset:], []byte(typ))
			if i < 0 {
				break
			}
			at := offset + i
			offset = at + len(typ)
			if lexctx.KindAt(regions, at) != lexctx.KindCode {
				continue
			}
			if containsWord(sameLineBefore(content, at), name) {
				return true
			}
		}
	}
	return false
}

// sameLineBefore returns content from the start of the line containing at up to
// at — the declaration text that must name the variable being typed.
func sameLineBefore(content []byte, at int) []byte {
	start := at
	for start > 0 && content[start-1] != '\n' {
		start--
	}
	return content[start:at]
}

// containsWord reports whether seg contains word as a whole identifier.
func containsWord(seg []byte, word string) bool {
	for offset := 0; ; {
		i := bytes.Index(seg[offset:], []byte(word))
		if i < 0 {
			return false
		}
		at := offset + i
		offset = at + 1
		if at > 0 && isWordByte(seg[at-1]) {
			continue
		}
		if end := at + len(word); end < len(seg) && isWordByte(seg[end]) {
			continue
		}
		return true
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
