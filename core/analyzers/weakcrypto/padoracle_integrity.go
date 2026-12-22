package weakcrypto

import (
	"regexp"
	"strings"
)

// A padding oracle needs two things: failures the caller can tell apart
// (CWE-203), and ciphertext that is decrypted without checking that it was
// not altered (CWE-649). The rule claims the second unless the function
// verifies a MAC above the clause.
const (
	paddingOracleCWEs = "CWE-203, CWE-649"
	paddingAnswerCWE  = "CWE-203"
)

var (
	// macCheckRe: a constant-time comparison, a MAC library's own check, or a
	// call named for checking a MAC or signature.
	macCheckRe = regexp.MustCompile(`\b(?:timingSafeEqual|compare_digest|constant_time_compare|hash_equals|ConstantTimeCompare|FixedTimeEquals|verify_slice|isValidAuthenticationCode)\b` +
		`|\b\w*secure_compare\b|\bhmac\.Equal\b|\bMessageDigest\.isEqual\b` +
		`|\bArrays\.equals\s*\([^\n]*(?:[Mm]ac|MAC)` +
		`|\b(?:\w*mac)\.verify\s*\(` +
		`|\b\w*(?:[Vv]erif|[Cc]heck|[Vv]alid)\w*(?:mac|Mac|MAC|[Ss]ignature)(?:[A-Z_]\w*)?\s*\(`)
	// methodRe: the first line of a method in a language with no keyword for
	// it; blockRe: a statement that looks like one.
	methodRe = regexp.MustCompile(`^\s*[\w<>\[\], @.?]+\([^;]*\{\s*$`)
	blockRe  = regexp.MustCompile(`\b(?:if|else|for|foreach|while|switch|try|catch|using|synchronized|lock|with|new)\b`)
)

// macCheckLines returns the lines of code that verify a MAC. It is read once a
// file, as neighbouring clauses look back over the same lines.
func macCheckLines(code string) map[int]bool {
	var at []int
	for _, m := range macCheckRe.FindAllStringIndex(code, -1) {
		at = append(at, m[0])
	}
	return lineNumbers(code, at)
}

// paddingCWEs is what the rule claims for the clause at lines[i].
func paddingCWEs(lines []string, macChecks map[int]bool, i int) string {
	level := indentOf(lines[i])
	for j := i - 1; j >= max(0, i-clauseLookback); j-- {
		if macChecks[j] {
			return paddingAnswerCWE
		}
		if indent := indentOf(lines[j]); indent < level && strings.Trim(lines[j], " \t\r{") != "" {
			level = indent
			if functionRe.MatchString(lines[j]) || methodRe.MatchString(lines[j]) && !blockRe.MatchString(lines[j]) {
				break
			}
		}
	}
	return paddingOracleCWEs
}
