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
	// call named for checking a MAC or signature. The name alone, imported or
	// passed on, checks nothing. Ruby calls secure_compare without parentheses
	// too: `secure_compare a, b`. Arguments are read 200 characters ahead, so
	// that one long line does not cost its length for each call on it.
	macCheckRe = regexp.MustCompile(`\b(?:timingSafeEqual|compare_digest|constant_time_compare|hash_equals|ConstantTimeCompare|FixedTimeEquals|verify_slice|isValidAuthenticationCode|hmac\.Equal|MessageDigest\.isEqual)\s*(?:\?\.\s*)?\(` +
		`|\b\w*secure_compare(?:\s*\(|[ \t][^\n]{0,200},)` +
		`|\bArrays\.equals\s*\([^\n]{0,200}(?:[Mm]ac|MAC)` +
		`|\b(?:\w*mac)\.verify\s*\(` +
		`|\b\w*(?:[Vv]erif|[Cc]heck|[Vv]alid)\w*(?:mac|Mac|MAC|[Ss]ignature)(?:[A-Z_]\w*)?\s*\(`)
	// methodRe: the start of a method in a language with no keyword for it;
	// blockRe: a statement that looks like one.
	methodRe = regexp.MustCompile(`^\s*[\w<>\[\], @.?]+\([^;{}]*\)[^(){};]*\{`)
	blockRe  = regexp.MustCompile(`\b(?:if|else|for|foreach|while|switch|try|catch|using|synchronized|lock|with|new)\b`)
	// declaredRe: a function with a name, not one passed to a call. typeRe: a
	// class or another body that holds functions.
	declaredRe = regexp.MustCompile(`^\s*(?:[\w@]+\s+)*(?:def|func|fun|fn|function)\b|=\s*(?:async\s+)?(?:function\b|\([^()]*\)[^=()]*=>|\w+\s*=>)`)
	typeRe     = regexp.MustCompile(`^\s*(?:[\w@]+\s+)*(?:class|module|struct|trait|impl|interface|object|namespace|extension|enum)(?:\s+[\w<]|\s*\{)`)
	// guardRe: a line whose block runs in place: a condition, a loop, a try, or
	// an assignment continued on the next line.
	guardRe = regexp.MustCompile(`^[\s}]*(?:if|elif|elsif|else|unless|guard|for|foreach|while|try|with|using|synchronized|lock)\b|=\s*$`)
	// optionalRe: a line whose block may be skipped, unless the line breaks off
	// inside its condition.
	optionalRe = regexp.MustCompile(`^[\s}]*(?:if|elif|elsif|else|unless|guard)\b`)
	unendedRe  = regexp.MustCompile(`(?:\(|&&|\|\||,|\b(?:and|or|not|if|elif|elsif|unless|guard))\s*\\?\s*$`)
	// decryptCallRe: a call that decrypts, not one that makes a decryptor.
	decryptCallRe = regexp.MustCompile(`\b\w*[Dd]ecrypt(?:[A-Z_]\w*)?\s*\(|(?i:cipher)\w*\.(?:doFinal|final|finalize)\s*\(`)
	tryRe         = regexp.MustCompile(`\b(?:try|begin)\b`)
	branchRe      = regexp.MustCompile(`\b(?:if|else|unless)\b`)
	// rescueRe, blockStartRe: a Ruby clause, and a block it may belong to that
	// is not a method.
	rescueRe     = regexp.MustCompile(`^\s*rescue\b`)
	blockStartRe = regexp.MustCompile(`\bbegin\s*$|\bdo\b\s*(?:\|[^|]*\|)?\s*$`)
)

// checkOrder is what the claim reads of a file: the lines that verify a MAC and
// the lines that decrypt. It is read once, as neighbouring clauses look back
// over the same lines.
type checkOrder struct {
	lines            []string
	checks, decrypts map[int]bool
}

// readCheckOrder reads code that has its comments and strings blanked: a log
// message may name a check.
func readCheckOrder(code string) *checkOrder {
	o := &checkOrder{strings.Split(code, "\n"), matchLines(macCheckRe, code), matchLines(decryptCallRe, code)}
	for i := range o.checks {
		if o.decrypts[i] && !checksFirst(o.lines[i]) {
			delete(o.checks, i)
		}
	}
	return o
}

// checksFirst reports whether line verifies a MAC, before anything it decrypts.
func checksFirst(line string) bool {
	check := macCheckRe.FindStringIndex(line)
	if len(check) == 0 {
		return false
	}
	return !decryptCallRe.MatchString(line[:check[0]])
}

func matchLines(re *regexp.Regexp, code string) map[int]bool {
	var at []int
	for _, m := range re.FindAllStringIndex(code, -1) {
		at = append(at, m[0])
	}
	return lineNumbers(code, at)
}

// checkedInLine reports whether the clause on line i stands behind its whole
// try, and that try always verifies a MAC before it decrypts.
func (o *checkOrder) checkedInLine(i int) bool {
	body := tryBody(o.lines[i])
	if !checksFirst(body) {
		return false
	}
	before := body[:macCheckRe.FindStringIndex(body)[0]]
	branch := branchRe.FindAllStringIndex(before, -1)
	if len(branch) == 0 {
		return true
	}
	// In the condition itself, or after its branch, the check always runs.
	since := before[branch[len(branch)-1][1]:]
	return strings.Count(since, "(") > strings.Count(since, ")") ||
		strings.ContainsAny(since, ";}") && strings.Count(since, "{") <= strings.Count(since, "}")
}

// tryBody returns what stands on line between the try that owns its padding
// clause and that try's first clause, or "" if they are not both there. Tries
// that were closed before the clause, or are inside it, are not the owner.
func tryBody(line string) string {
	clauses := clauseRe.FindAllStringIndex(line, -1)
	for i, c := range clauses {
		next := len(line)
		if i+1 < len(clauses) {
			next = clauses[i+1][0]
		}
		head, _, _ := strings.Cut(line[c[1]:next], "{")
		if !typedPaddingRe.MatchString(head) {
			continue
		}
		tries, open, end := tryRe.FindAllStringIndex(line[:c[0]], -1), 0, c[0]
		for k := len(tries) - 1; k >= 0; k-- {
			from := tries[k][1]
			open += strings.Count(line[from:end], "{") - strings.Count(line[from:end], "}")
			end = from
			if open == 0 {
				return line[from : from+clauseRe.FindStringIndex(line[from:])[0]]
			}
		}
		return ""
	}
	return ""
}

// paddingCWEs is what the rule claims for the clause at lines[i]. It walks up
// to the start of the function or class the clause is in, and leaves CWE-649 out
// only for a check that plainly runs before the clause: one at the clause's own
// depth or further out, or one in a block that runs in place. A check that comes
// after the decryption in its block, where the padding error skips it, does not
// count, nor does one in a condition's branch. Where that is not clear it claims
// both.
func paddingCWEs(lines []string, order *checkOrder, i int) string {
	if order.checkedInLine(i) {
		return paddingAnswerCWE
	}
	level := indentOf(lines[i])
	// A Ruby method's own rescue stands at the indentation of its def.
	ownRescue := rescueRe.MatchString(lines[i])
	// A check in the block being passed, whose opener is not known, and the
	// indentation of the outermost line seen so far that leads to it.
	inner, innerAt := false, 0
	for j := i - 1; j >= max(0, i-clauseLookback); j-- {
		line, indent := lines[j], indentOf(lines[j])
		if strings.TrimSpace(line) == "" || indent > level {
			switch {
			case order.checks[j]:
				inner, innerAt = true, indent
			case order.decrypts[j]:
				inner = false
			case inner && indent < innerAt && strings.TrimSpace(line) != "":
				inner, innerAt = !skippable(line), indent
			}
			continue
		}
		// The patterns run only where they decide something: files repeat
		// clauses, and each looks back over the same lines.
		if order.checks[j] && !declaresFunction(line) || inner && guardRe.MatchString(line) && !skippable(line) {
			return paddingAnswerCWE
		}
		if ownRescue {
			switch {
			case declaresFunction(line):
				return claim(inner)
			case blockStartRe.MatchString(line):
				if inner {
					return paddingAnswerCWE
				}
				ownRescue = false
			}
		}
		inner = false
		if indent < level {
			if opensScope(line) {
				return paddingOracleCWEs
			}
			level, ownRescue = indent, rescueRe.MatchString(line)
		}
	}
	return paddingOracleCWEs
}

// skippable reports whether line opens a block that may not run. A line that
// breaks off inside its condition does not open one yet: what follows is the
// condition, which is read either way.
func skippable(line string) bool {
	return optionalRe.MatchString(line) && !unendedRe.MatchString(line)
}

func claim(checked bool) string {
	if checked {
		return paddingAnswerCWE
	}
	return paddingOracleCWEs
}

// opensScope reports whether line starts a function, named or not, or a class.
// A clause does not, though its arrow may look it: `rescue E => e`,
// `.catch((e) => {`.
func opensScope(line string) bool {
	return functionRe.MatchString(line) && !clauseRe.MatchString(line) || declaresFunction(line) || typeRe.MatchString(line)
}

// declaresFunction reports whether line starts a function with a name.
func declaresFunction(line string) bool {
	return declaredRe.MatchString(line) || methodRe.MatchString(line) && !blockRe.MatchString(line[:strings.IndexByte(line, '{')])
}
