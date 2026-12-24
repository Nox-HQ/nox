package outbound

import (
	"regexp"
	"strings"
)

// branchDecides reports whether the if whose keyword ends at kw decides the
// request at reqStart: the request stands in one of its branches, or a branch
// that starts on the check's outcome always leaves before the request. An exit
// under a further condition, or one that belongs to a later statement, does not
// count (#1379).
//
// Which outcome leaves is not read: a guard that leaves for the safe values
// counts too.
func branchDecides(w string, depth []int, kw, reqStart int) bool {
	indent := lineIndent(w, kw)
	if !isIdentByte(w[reqStart]) {
		reqStart++ // the match starts at the byte before the call
	}
	first := true
	for plain := false; ; {
		body := kw
		if !plain {
			body = conditionEnd(w, kw)
		}
		from, to, next := branchBody(w, depth, body, indent)
		if from < 0 {
			return false
		}
		if reqStart >= from && reqStart < to || (first || plain) && leaves(w, depth, from, to) {
			return true
		}
		m := elseWord.FindStringSubmatchIndex(w[next:])
		if len(m) < 4 || lineIndent(w, next+m[2]) != indent {
			return false
		}
		kw = next + m[3]
		first, plain = false, strings.HasSuffix(w[next+m[2]:kw], "else")
	}
}

var (
	// elseWord is what goes on after a branch, up to the next condition.
	elseWord = regexp.MustCompile(`^[\s;]*(else\s+if|elif|else)\b`)
	// moreCondition follows a parenthesis that closes only part of a condition.
	moreCondition = regexp.MustCompile(`^(?:&&|\|\||[=!<>]=|[<>.?+*/%-]|(?:and|or|is|in|not)\b)`)
	// leavesRe is a statement that leaves the handler or the loop.
	leavesRe = regexp.MustCompile(`^(?:[\w$]+\.)*(?:return|raise|throw|abort|exit|redirect|panic|continue|break|reject)\b`)
)

// conditionEnd is where the condition that starts at i ends: at the { or : of
// its branch, or at the branch's only statement.
func conditionEnd(w string, i int) int {
	i = skipSpace(w, i)
	grouped := i < len(w) && w[i] == '('
	for open := 0; i < len(w); i++ {
		switch w[i] {
		case '(', '[':
			open++
		case ')', ']':
			open--
			if open == 0 && grouped {
				if next := skipSpace(w, i+1); !moreCondition.MatchString(w[next:]) {
					return next
				}
			}
		case '{':
			// A set, a dict or an object. The brace of a branch follows a condition
			// in parentheses, which returned above.
			if i = matchBrace(w, i); i < 0 {
				return len(w)
			}
		case ':':
			if open == 0 {
				return i
			}
		}
	}
	return len(w)
}

// branchBody is the span of the branch at i, whose if stands at indent: a {…}
// block, the lines indented under a colon, or one statement. An else of the same
// if stands at next: behind the block's own brace.
func branchBody(w string, depth []int, i, indent int) (from, to, next int) {
	i = skipSpace(w, i)
	switch {
	case i == len(w):
		return -1, -1, -1
	case w[i] == '{':
		if end := matchBrace(w, i); end >= 0 {
			return i + 1, end, end + 1
		}
		return i + 1, len(w), len(w)
	case w[i] == ':':
		to = indentedEnd(w, i+strings.IndexByte(w[i:]+"\n", '\n'), indent)
		return i + 1, to, to
	}
	to = stmtEnd(w, depth, i)
	return i, to, to
}

func skipSpace(w string, i int) int {
	return len(w) - len(strings.TrimLeft(w[i:], " \t\r\n"))
}

// indentedEnd is where the lines after the line break at i stop being indented
// deeper than indent.
func indentedEnd(w string, i, indent int) int {
	for i < len(w) {
		line, _, _ := strings.Cut(w[i+1:], "\n")
		if strings.TrimSpace(line) != "" && lineIndent(w, i+1) <= indent {
			return i
		}
		i += 1 + len(line)
	}
	return len(w)
}

// leaves reports whether the statements in [from, to) always leave: one of
// them, not nested in anything, is an exit.
func leaves(w string, depth []int, from, to int) bool {
	column := -1
	for i := from; i < to; {
		switch {
		case strings.IndexByte(" \t\r\n;}", w[i]) >= 0:
			i++
			continue
		case w[i] == '{':
			if i = matchBrace(w, i); i < 0 {
				return false
			}
			continue
		}
		end := min(stmtEnd(w, depth, i), to)
		nested := false
		if startsLine(w, i) {
			if column < 0 {
				column = lineIndent(w, i)
			}
			nested = lineIndent(w, i) > column
		}
		if !nested && leavesRe.MatchString(w[i:end]) {
			return true
		}
		i = max(end, i+1)
	}
	return false
}

// startsLine reports whether only spaces stand before i on its line.
func startsLine(w string, i int) bool {
	return strings.TrimSpace(w[lineStart(w, i):i]) == ""
}

// lineIndent is the indentation of the line that holds i.
func lineIndent(w string, i int) int {
	line := w[lineStart(w, i):]
	return len(line) - len(strings.TrimLeft(line, " \t"))
}
