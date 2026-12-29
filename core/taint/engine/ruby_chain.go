package engine

import (
	"regexp"
	"strings"
)

// A Ruby call often goes on in the next line (#1588):
//
//	out = Open3
//	  .capture3(v)
//	q = base(1)
//	  .concat(v)
//
// Read as one statement, a value in one call was blamed on another of the chain, and the
// findings moved to the first line of it (tree_ruby.go). So each line stays a statement of
// its own and only gets what it lacks: a line without a call moves down to the one that has
// it, and behind the assignment of a variable the next line is `q = q.concat(v)`.

var (
	rubyNoCallYet = regexp.MustCompile(`^\s*(?:@{0,2}\w+\s*(?:\|\|)?=\s*)?@{0,2}[A-Za-z_]\w*(?:(?:\.|::|&\.)\w+)*\s*$`)
	rubySetsName  = regexp.MustCompile(`^\s*(@{0,2}[A-Za-z_]\w*)\s*(?:\|\|)?=[^=~>]`)
	rubyKeyword   = regexp.MustCompile(`^\s*(?:end|else|begin|ensure|rescue|do|then|return|next|break|redo|retry)\b`)
)

// maxBareLines is how many lines without a call are joined. Each writes out the text again.
const maxBareLines = 20

// maxChainSet is how long `  q = q` may be, which each line of a chain gets.
const maxChainSet = 200

func followRubyChains(lines []logicalLine) []logicalLine {
	out := make([]logicalLine, 0, len(lines))
	name, joined := "", 0 // the variable that the chain goes into, the lines joined to the last one
	for _, ll := range lines {
		next := strings.TrimLeft(ll.code, " \t")
		if next == "" {
			continue // a comment may stand between
		}
		n := len(out) - 1
		if n >= 0 && len(ll.raw) == len(ll.code) && len(out[n].raw) == len(out[n].code) {
			head := strings.TrimRight(out[n].code, " \t")
			dotBehind := strings.HasSuffix(head, ".") && !strings.HasSuffix(head, "..")
			if dotBehind || opensWithMemberAccess(next, []string{"&."}) {
				call := ll.raw[len(ll.code)-len(next):]
				if dotBehind {
					head = head[:len(head)-1]
					next, call = "."+next, "."+call
				}
				next, call = strings.TrimPrefix(next, "&"), strings.TrimPrefix(call, "&")
				margin := len(head) - len(strings.TrimLeft(head, " \t"))
				switch {
				case joined < maxBareLines && rubyNoCallYet.MatchString(head) && !rubyKeyword.MatchString(head) && !endsInNoArgSink(head):
					out[n] = logicalLine{line: ll.line, code: head + next, raw: out[n].raw[:len(head)] + call}
					joined++
				case name != "" && margin+2*len(name) < maxChainSet:
					set := head[:margin] + name + " = " + name
					out, joined = append(out, logicalLine{line: ll.line, code: set + next, raw: set + call}), 0
				default:
					out, joined = append(out, ll), 0
				}
				continue
			}
		}
		name, joined = "", 0
		if m := rubySetsName.FindStringSubmatch(ll.code); m != nil {
			name = m[1]
		}
		out = append(out, ll)
	}
	return out
}

// endsInNoArgSink reports a line that ends in v.html_safe, which is a finding where it stands.
func endsInNoArgSink(code string) bool {
	return rubyNoArgSinkMethods[strings.TrimSpace(code[strings.LastIndexByte(code, '.')+1:])]
}
