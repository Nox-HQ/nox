package weakcrypto

import (
	"regexp"
	"slices"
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
	// coversRe: an exception type for other decryption failures. A clause or
	// handler for one of these that answers like the padding one hides it. A
	// wrong block length does not count: it says nothing about the padding.
	// IllegalArgumentException is what decoding a garbled plaintext throws.
	coversRe = regexp.MustCompile(`\b(?:GeneralSecurity|Runtime|IllegalArgument|InvalidKey)?Exception\b|\bThrowable\b|\b\w*(?:Crypto|Decrypt)\w*(?:Exception|Error)\b`)
	// catchAllRe: a Scala pattern that matches any exception.
	catchAllRe = regexp.MustCompile(`^(?:\w+|NonFatal\s*\(\s*\w+\s*\))$`)
	// throwNameRe: a statement that throws a variable.
	throwNameRe = regexp.MustCompile(`\bthrow\s+\$?(\w+)\s*(?:;|\n|$)`)
	// throwsRe: the exceptions a Java method declares, not those it handles.
	throwsRe = regexp.MustCompile(`\bthrows\b.*`)
	// messageRe: text put in a field, such as the message a page shows. A
	// declaration (`String why = "..."`) has a type before the name.
	messageRe = regexp.MustCompile(`(?:^|[;{}])\s*(?:this\.)?\w+\s*=\s*"`)
	// caseClauseRe: a clause of a Scala catch block.
	caseClauseRe = regexp.MustCompile(`(?m)^[ \t]*(case)\s+([^=\n]{1,300}?)\s*=>`)
	nextCaseRe   = regexp.MustCompile(`^\s*(case)\s+([^=\n]{1,300}?)\s*=>`)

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

	for _, form := range clauseForms {
		for _, m := range form.first.FindAllStringSubmatchIndex(masked, -1) {
			types := masked[m[form.types]:m[form.types+1]]
			if !typedPaddingRe.MatchString(types) {
				continue
			}
			judged = append(judged, m[form.at])
			end := form.end(masked, m[1])
			if aead || end < 0 || coversOthers(types) {
				continue
			}
			body := code[m[1]:end]
			if tellsCaller(types, body) && !form.answeredAlike(code, masked, body, end) {
				answered = append(answered, m[form.at])
			}
		}
	}
	if !aead {
		answered = append(answered, paddingHandlers(code, masked)...)
	}
	return answered, judged
}

// clauseForm is one way to write the clauses of a try. at and types index the
// submatches of first and next: where the clause starts, and what it catches.
type clauseForm struct {
	first, next *regexp.Regexp
	at, types   int
	end         func(masked string, start int) int
	covers      func(types string) bool
}

var clauseForms = []clauseForm{
	{catchClauseRe, nextClauseRe, 0, 2, blockEnd, coversOthers},
	{caseClauseRe, nextCaseRe, 2, 4, caseEnd, func(types string) bool {
		return coversOthers(types) || catchAllRe.MatchString(types)
	}},
}

// answeredAlike reports whether a later clause of the same try covers other
// decryption failures and has the same body as the one whose body ends at end.
func (f *clauseForm) answeredAlike(code, masked, body string, end int) bool {
	want := squeeze(body)
	for range maxSiblings {
		rest := strings.TrimPrefix(masked[end:], "}")
		from := len(masked) - len(rest)
		m := f.next.FindStringSubmatchIndex(rest)
		if m == nil {
			return false
		}
		start := from + m[1]
		if end = f.end(masked, start); end < 0 {
			return false
		}
		if f.covers(rest[m[f.types]:m[f.types+1]]) && squeeze(code[start:end]) == want {
			return true
		}
	}
	return false
}

// coversOthers reports whether types names an exception for other decryption
// failures. A padding type named for decryption is not one.
func coversOthers(types string) bool {
	return coversRe.MatchString(typedPaddingRe.ReplaceAllString(types, ""))
}

// tellsCaller reports whether a clause catching types answers or shows a
// message. Passing on the exception it caught is not an answer: the caller's
// own clause is judged.
func tellsCaller(types, body string) bool {
	body, _ = dropRethrow(types, body)
	return answerRe.MatchString(body) || messageRe.MatchString(body)
}

// dropRethrow removes from body each statement that throws a variable named in
// header, and reports whether there was one.
func dropRethrow(header, body string) (rest string, dropped bool) {
	names := strings.FieldsFunc(header, func(r rune) bool { return !isWordRune(r) })
	rest = throwNameRe.ReplaceAllStringFunc(body, func(stmt string) string {
		if slices.Contains(names, throwNameRe.FindStringSubmatch(stmt)[1]) {
			dropped = true
			return ""
		}
		return stmt
	})
	return rest, dropped
}

func isWordRune(r rune) bool {
	return r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

// paddingHandlers returns the offsets of the framework handlers that answer a
// padding exception differently from the handlers of other decryption failures.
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
		types := throwsRe.ReplaceAllString(signature, "")
		if m[2] >= 0 && strings.TrimSpace(masked[m[2]:m[3]]) != "" {
			types = masked[m[2]:m[3]]
		}
		switch {
		case !typedPaddingRe.MatchString(types):
			if coversOthers(types) {
				others[squeeze(body)] = true
			}
		case !coversOthers(types):
			if _, rethrows := dropRethrow(signature, body); !rethrows || tellsCaller(signature, body) {
				padding = append(padding, handler{m[0], squeeze(body)})
			}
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
				rest, _, _ := strings.Cut(code[i+1:min(len(code), i+1+maxClause)], "\n")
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
			return masked[from:i], code[i+1 : end], true
		}
	}
	return "", "", false
}

// caseEnd returns where a Scala case clause whose body starts at start ends: at
// the next case or at the brace closing the catch block. It returns -1 when
// neither comes within maxClause.
func caseEnd(masked string, start int) int {
	depth := 0
	for i := start; i < min(len(masked), start+maxClause); i++ {
		switch masked[i] {
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return i
			}
			depth--
		case '\n':
			if depth == 0 && strings.HasPrefix(strings.TrimLeft(masked[i:min(len(masked), i+200)], " \t\r\n"), "case ") {
				return i
			}
		}
	}
	return -1
}

// blockEnd returns the offset of the brace closing the block whose body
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
				return i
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
