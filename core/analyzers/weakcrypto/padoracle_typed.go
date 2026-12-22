package weakcrypto

import (
	"regexp"
	"strings"

	"github.com/nox-hq/nox/core/lexctx"
)

// Padding failures told apart by their exception type: a catch clause, wherever
// it stands on its line, and the handler a framework calls for the exception
// (Spring @ExceptionHandler, Micronaut @Error, a JAX-RS ExceptionMapper).

const (
	// maxClause bounds the body read for one clause or handler, in bytes.
	maxClause = 8 << 10
	// maxSignature bounds the text between a handler's annotation and its body.
	maxSignature = 1 << 10
	// maxSiblings bounds the later clauses of one try that are compared.
	maxSiblings = 8
)

var (
	catchClauseRe = regexp.MustCompile(`\bcatch\s*\(([^(){}]{1,300})\)\s*\{`)
	nextClauseRe  = regexp.MustCompile(`^\s*catch\s*\(([^(){}]{1,300})\)\s*\{`)
	// handlerRe: a method the framework calls for an exception, with the
	// exceptions the annotation lists, if it lists any.
	handlerRe = regexp.MustCompile(`@(?:[\w.]+\.)?(?:ExceptionHandler|ServerExceptionMapper|Error)\b(?:\s*\(([^()]{0,600})\))?`)
	// mapperRe: a class that answers for one exception type.
	mapperRe = regexp.MustCompile(`\bException(?:Mapper|Handler)\s*<\s*[\w.]*Padding\w*Exception\b`)
	// broadRe: an exception type that covers every decryption failure.
	broadRe = regexp.MustCompile(`\b(?:GeneralSecurityException|RuntimeException|Exception|Throwable)\b`)
	// blockSizeRe: a wrong length says nothing about the padding, so a clause
	// for it is no cover for one that does.
	blockSizeRe = regexp.MustCompile(`\bIllegalBlockSizeException\b`)
	// messageRe: text put in a field, such as the message a page shows. A
	// declaration (`String why = "..."`) has a type before the name.
	messageRe = regexp.MustCompile(`(?:^|[;{}])\s*(?:this\.)?\w+\s*=\s*"`)
	// caseClauseRe: a Scala catch clause.
	caseClauseRe = regexp.MustCompile(`^\s*case\s+\w+\s*:\s*[\w.|\s]*Padding\w*(?:Error|Exception)\b[^=]*=>`)

	aeadRe        = regexp.MustCompile(`(?i)/GCM/|\bChaCha20\b`)
	paddedModesRe = regexp.MustCompile(`(?i)/(?:CBC|ECB)/|getInstance\s*\(\s*"(?:AES|DES|DESede|Blowfish)"`)
)

// typedPaddingFailures returns the offsets in code of the clauses and handlers
// that answer a padding exception on its own, and of the padding clauses it
// judged, answered or not. masked is code with string bodies blanked.
func typedPaddingFailures(code, masked string) (answered, judged []int) {
	if !typedPaddingRe.MatchString(masked) { // the common case, for speed
		return nil, nil
	}
	// AEADBadTagException is a BadPaddingException: with an authenticated
	// cipher alone, the clause handles a failed tag, not a padding oracle.
	aead := aeadRe.MatchString(code) && !paddedModesRe.MatchString(code)

	for _, m := range catchClauseRe.FindAllStringSubmatchIndex(masked, -1) {
		if !typedPaddingRe.MatchString(masked[m[2]:m[3]]) {
			continue
		}
		judged = append(judged, m[0])
		end := blockEnd(masked, m[1])
		if aead || end < 0 {
			continue
		}
		body := code[m[1] : end-1]
		if tellsCaller(body) && !answeredAlike(code, masked, body, end) {
			answered = append(answered, m[0])
		}
	}
	if !aead {
		answered = append(answered, paddingHandlers(code, masked)...)
	}
	return answered, judged
}

// tellsCaller reports whether a clause answers or shows a message.
func tellsCaller(body string) bool {
	return !rethrowRe.MatchString(body) && (answerRe.MatchString(body) || messageRe.MatchString(body))
}

// answeredAlike reports whether a later clause of the same try, starting at
// end, has the same body, so the padding failure is not told apart from it.
func answeredAlike(code, masked, body string, end int) bool {
	want := squeeze(body)
	for range maxSiblings {
		m := nextClauseRe.FindStringSubmatchIndex(masked[end:])
		if m == nil {
			return false
		}
		start, types := end+m[1], masked[end+m[2]:end+m[3]]
		if end = blockEnd(masked, start); end < 0 {
			return false
		}
		if !blockSizeRe.MatchString(types) && squeeze(code[start:end-1]) == want {
			return true
		}
	}
	return false
}

// paddingHandlers returns the offsets of the framework handlers that answer a
// padding exception differently from every other handler in the file.
func paddingHandlers(code, masked string) []int {
	type handler struct {
		at   int
		body string
	}
	var padding []handler
	others := map[string]bool{}
	for _, m := range handlerRe.FindAllStringSubmatchIndex(masked, -1) {
		signature, body, ok := handlerBody(code, masked, m[1])
		if !ok {
			continue
		}
		types := signature
		if m[2] >= 0 && strings.TrimSpace(masked[m[2]:m[3]]) != "" {
			types = masked[m[2]:m[3]]
		}
		switch {
		case !typedPaddingRe.MatchString(types):
			others[squeeze(body)] = true
		case !broadRe.MatchString(types) && !rethrowRe.MatchString(body):
			padding = append(padding, handler{m[0], squeeze(body)})
		}
	}
	var out []int
	for _, h := range padding {
		if !others[h.body] {
			out = append(out, h.at)
		}
	}
	for _, m := range mapperRe.FindAllStringIndex(masked, -1) {
		out = append(out, m[0])
	}
	return out
}

// handlerBody returns the signature and the body of the method whose annotation
// ends at from. A Kotlin body may be an expression after `=`.
func handlerBody(code, masked string, from int) (signature, body string, ok bool) {
	depth := 0
	for i := from; i < min(len(masked), from+maxSignature); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ';', '}':
			if depth <= 0 {
				return "", "", false
			}
		case '=':
			if depth <= 0 {
				rest, _, _ := strings.Cut(code[i+1:], "\n")
				return masked[from:i], rest, true
			}
		case '{':
			if depth > 0 {
				continue
			}
			end := blockEnd(masked, i+1)
			if end < 0 {
				return "", "", false
			}
			return masked[from:i], code[i+1 : end-1], true
		}
	}
	return "", "", false
}

// blockEnd returns the offset after the brace closing the block whose body
// starts at start, or -1 when it does not close within maxClause.
func blockEnd(masked string, start int) int {
	depth := 1
	for i := start; i < min(len(masked), start+maxClause); i++ {
		switch masked[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// squeeze drops white space, so that layout does not tell two answers apart.
func squeeze(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// lineNumbers returns the 0-based lines of offsets in code.
func lineNumbers(code string, offsets []int) map[int]bool {
	out := map[int]bool{}
	raw := []byte(code)
	defer lexctx.Pin(raw)()
	for _, off := range offsets {
		out[lexctx.LineForOffset(raw, off)-1] = true
	}
	return out
}
