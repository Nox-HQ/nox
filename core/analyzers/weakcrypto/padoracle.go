package weakcrypto

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/rules"
	"github.com/nox-hq/nox/core/source"
)

// CRYPTO-005: a padding oracle. Unauthenticated CBC decryption is only
// exploitable when the caller can tell a padding failure from any other
// failure; this rule reports the code that makes that distinction: a catch
// clause for a padding error, or a condition on a caught error that tests it
// for a padding failure, followed by an answer (a return, a throw, a response)
// of its own. Typed errors are read in padoracle_typed.go. A single answer for every failure is not reported.
const paddingOracleRuleID = "CRYPTO-005"

func paddingOracleRule() *rules.Rule {
	return &rules.Rule{
		ID:          paddingOracleRuleID,
		Version:     "1.0",
		Description: "Padding oracle: a decryption failure caused by bad padding is answered differently from other failures (CWE-203), and the ciphertext is not checked for changes (CWE-649)",
		Severity:    findings.SeverityHigh,
		// Medium: the distinction is read from the code; whether the
		// ciphertext is the caller's to choose is not.
		Confidence: findings.ConfidenceMedium,
		Tags:       []string{"crypto", "padding-oracle", "cbc", "owasp-a02"},
		Remediation: "Answering a padding failure differently (another status, message, error type or timing) lets a client decrypt CBC ciphertext one byte at a time by submitting modified copies. " +
			"Use authenticated encryption (AES-GCM, ChaCha20-Poly1305, or Fernet / libsodium secretbox), or encrypt-then-MAC and verify the MAC with a constant-time comparison before decrypting. " +
			"Until then, answer every decryption failure with one indistinguishable response.",
		References: []string{
			"https://cwe.mitre.org/data/definitions/203.html",
			"https://cwe.mitre.org/data/definitions/649.html",
			"https://owasp.org/www-community/attacks/Padding_Oracle_Attack",
		},
		Metadata: map[string]string{"cwe": paddingOracleCWEs},
	}
}

var (
	// paddingMarkRe: a padding failure, as error text or an error name.
	paddingMarkRe = regexp.MustCompile(`(?i)bad[ _-]?decrypt|wrong final block length|padding`)
	// typedPaddingRe: an error type or sentinel named for a padding failure.
	typedPaddingRe = regexp.MustCompile(`\w*Padding\w*(?:Error|Exception)\b|\bErr\w*Padding\w*`)
	// decryptsRe: the file decrypts something.
	decryptsRe = regexp.MustCompile(`(?i)decrypt|decipher|cipher|unpad`)
	// catchHeadRe: a clause that handles an error by its type.
	catchHeadRe = regexp.MustCompile(`^\s*(?:\}\s*)?(?:catch|except|rescue)\b`)
	// condHeadRe: a condition.
	condHeadRe = regexp.MustCompile(`^\s*(?:\}\s*)?(?:if|elif|elsif|else\s+if|unless)\b`)
	// errishRe: the condition tests a caught error or its message.
	errishRe = regexp.MustCompile(`\b(?:err|e|error|ex|exc|exception|message|msg|reason|cause)\b|\binstanceof\b|\bisinstance\b|\bis_a\?|\berrors\.(?:Is|As)\b`)
	// answerRe: the branch answers on its own.
	answerRe = regexp.MustCompile(`\b(?:return|throw|raise|abort|render|halt)\b` +
		`|\b(?:res|reply|response|resp|ctx|c|w)\s*\.\s*(?:status|json|send|code|redirect|write|JSON|String|WriteHeader|Write)\b` +
		`|\bhttp\.Error\b|\bStatusCode\s*\(|\bBadRequest\s*\(|\bjsonify\s*\(|\bHttpResponse\w*\s*\(|\bhttp_response_code\s*\(|\bNextResponse\b|\bResponseEntity\b`)
	// rethrowRe: a branch that only throws a name, or rethrows with none.
	rethrowRe = regexp.MustCompile(`^\s*(?:throw|raise)(?:\s+(\$?\w+)(?:\s+(?:from|as)\s+[\w.]+|\.with_traceback\(.*\))?)?\s*;?\s*\}?\s*$`)
	// boundRe: the name a clause gives the error it caught: `catch (T e)`,
	// `catch (e: T)`, `.catch((e) =>`, `except T as e`, `rescue T => e`.
	boundRe = regexp.MustCompile(`\bcatch\s*\(+\s*(?:(?:async\s+)?function\s*\w*\s*\(\s*)?(?:(\w+)\s*(?::|=>)|[^(){}=:]*?(\$?\w+)\s*\))|\bexcept\b.*\bas\s+(\w+)|\brescue\b.*=>\s*(\w+)`)
	// clauseRe: a clause, named or not; functionRe: a function's first line.
	clauseRe   = regexp.MustCompile(`\b(?:catch|except|rescue)\b`)
	functionRe = regexp.MustCompile(`\bfunction\b|=>|->\s*\{?\s*$|\b(?:def|func|fun|fn|lambda)\b`)
	// conditionEndRe: where a one-line condition's body starts.
	conditionEndRe = regexp.MustCompile(`\b(?:return|throw|raise)\b|\{\s*$|:\s*$|\bthen\b`)
)

// scanPaddingOracle reports CRYPTO-005 in one file.
func scanPaddingOracle(path string, content []byte) []findings.Finding {
	if source.IsTestPath(path) {
		return nil
	}
	lang := lexctx.LangFromPath(path)
	if lang == lexctx.LangUnknown || !paddingMarkRe.Match(content) {
		return nil
	}
	// NoSuchPaddingException is an unknown cipher name, not a padding failure.
	// The substitute has the same length, so offsets are kept.
	content = bytes.ReplaceAll(content, []byte("NoSuchPaddingException"), []byte("NoSuchScheme_Exception"))
	code := blankComments(lang, content)
	decrypts := decryptsRe.MatchString(code)
	masked := string(lexctx.MaskNonCode(lang, content))
	answered, judged := typedPaddingFailures(code, masked)
	typed, done := lineNumbers(code, answered), lineNumbers(code, judged)
	lines := strings.Split(code, "\n")
	macChecks := sync.OnceValue(func() map[int]bool { return macCheckLines(masked) })
	var out []findings.Finding
	for i, line := range lines {
		cond := typedPaddingRe.FindString(line)
		if cond == "" {
			cond = "a padding exception"
		}
		if !typed[i] {
			var ok bool
			if cond, ok = paddingTest(line); !ok || done[i] {
				continue
			}
			if !decrypts && !typedPaddingRe.MatchString(cond) {
				continue
			}
			if !answersOnItsOwn(lines, i, len(cond)) {
				continue
			}
		}
		out = append(out, findings.Finding{
			RuleID:     paddingOracleRuleID,
			Severity:   findings.SeverityHigh,
			Confidence: findings.ConfidenceMedium,
			Location:   findings.Location{FilePath: path, StartLine: i + 1, EndLine: i + 1},
			Message: fmt.Sprintf("Padding oracle: %s is answered on its own, so a client can tell a padding failure from any other decryption failure and decrypt CBC ciphertext byte by byte. Use authenticated encryption, or verify a MAC before decrypting and answer every failure the same way.",
				strings.TrimSpace(cond)),
			Metadata: map[string]string{"cwe": paddingCWEs(lines, macChecks(), i)},
		})
	}
	return out
}

// paddingTest returns the condition part of line when line is a catch clause
// for a padding error, or a condition on a caught error testing it for one.
func paddingTest(line string) (string, bool) {
	cond := line
	if loc := conditionEndRe.FindStringIndex(line); loc != nil {
		cond = line[:loc[0]]
	}
	if !paddingMarkRe.MatchString(cond) {
		return "", false
	}
	switch {
	case catchHeadRe.MatchString(line):
		return cond, true
	case condHeadRe.MatchString(line) && errishRe.MatchString(cond):
		return cond, true
	}
	return "", false
}

// answersOnItsOwn reports whether the branch opened at lines[i] answers: the
// rest of the line, or the body lines that follow it, up to three, stopping at
// the first line indented no deeper than the branch (its closing brace, `end`,
// the next clause, or the statement after it).
func answersOnItsOwn(lines []string, i, condLen int) bool {
	if answers, done := judgeBranch(lines, i, condLen, lines[i][condLen:]); done {
		return answers
	}
	indent := indentOf(lines[i])
	for j := i + 1; j < len(lines) && j <= i+3; j++ {
		t := strings.TrimSpace(lines[j])
		if t == "" {
			continue
		}
		if indentOf(lines[j]) <= indent {
			return false
		}
		if answers, done := judgeBranch(lines, i, condLen, t); done {
			return answers
		}
	}
	return false
}

// judgeBranch reads one line of the branch opened at lines[i], statement by
// statement, and is done at the first that answers or passes the error on.
func judgeBranch(lines []string, i, condLen int, text string) (answers, done bool) {
	for _, stmt := range strings.Split(text, ";") {
		if passesOn(lines, i, condLen, stmt) {
			return false, true
		}
		if answerRe.MatchString(stmt) {
			return true, true
		}
	}
	return false, false
}

// passesOn reports whether stmt, in the branch opened at lines[i], rethrows the
// error that was caught, which leaves the answer to the caller, whose own
// clause is judged. Throwing anything else is an answer. The caught error is
// the name the clause around the branch gives it. Where that is not known (an
// error callback, a clause that names nothing or starts further up), it is what
// the condition tests.
func passesOn(lines []string, i, condLen int, stmt string) bool {
	m := rethrowRe.FindStringSubmatch(stmt)
	if m == nil {
		return false
	}
	if m[1] == "" {
		return true
	}
	if name := caughtName(lines, i, condLen); name != "" {
		return m[1] == name
	}
	return slices.Contains(strings.FieldsFunc(lines[i][:condLen], func(r rune) bool { return r != '$' && !isWordRune(r) }), m[1])
}

// clauseLookback is how many lines above a condition its clause may start.
const clauseLookback = 40

// caughtName is the name the clause holding lines[i] gives the error, or "". It
// walks outwards: only a line indented less than every line passed so far
// opens a block that is still open, so a clause beside the branch, already
// closed, is not taken for the one around it. A function in between ends the
// walk, as its error is a parameter.
func caughtName(lines []string, i, condLen int) string {
	if name, clause := boundName(lines[i][:condLen]); clause {
		return name
	}
	level := indentOf(lines[i])
	for j := i - 1; j >= max(0, i-clauseLookback) && level > 0; j-- {
		if indent := indentOf(lines[j]); indent < level && strings.Trim(lines[j], " \t\r{") != "" {
			level = indent
			if name, clause := boundName(lines[j]); clause {
				return name
			}
			if functionRe.MatchString(lines[j]) {
				return ""
			}
		}
	}
	return ""
}

// boundName is the name given to the error by the last clause on a line, and
// whether the line holds a clause.
func boundName(line string) (name string, clause bool) {
	at := clauseRe.FindAllStringIndex(line, -1)
	if at == nil {
		return "", false
	}
	if m := boundRe.FindStringSubmatch(line[at[len(at)-1][0]:]); m != nil {
		name = m[1] + m[2] + m[3] + m[4]
	}
	return name, true
}

func indentOf(s string) int {
	return len(s) - len(strings.TrimLeft(s, " \t"))
}
