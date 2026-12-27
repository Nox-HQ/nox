package ai

import (
	"bytes"
	"sort"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// docBlocks are the parts of a document that stand by themselves: a fenced code
// block, and a paragraph outside one.
type docBlocks struct {
	starts []int
	fenced []bool
}

func readBlocks(content []byte) docBlocks {
	d := docBlocks{starts: []int{0}, fenced: []bool{false}}
	fenced := false
	for from := 0; from < len(content); {
		end := bytes.IndexByte(content[from:], '\n')
		if end < 0 {
			break
		}
		line := bytes.TrimSpace(content[from : from+end])
		from += end + 1
		fence := bytes.HasPrefix(line, []byte("```")) || bytes.HasPrefix(line, []byte("~~~"))
		if fence {
			fenced = !fenced
		}
		if fence || len(line) == 0 && !fenced {
			d.starts, d.fenced = append(d.starts, from), append(d.fenced, fenced)
		}
	}
	return d
}

// insideCall reports whether a match in a document stands in the arguments of a
// call or in an object, as `max_tokens=1000000` does in an example that calls a
// model. `export TOOL_MAX_TOKENS=500000` stands in neither: it sets a budget
// (#1553).
//
// It reads the code block or paragraph the match is in, at most maxToolList
// bytes back. In a sentence, a bracket behind a blank is no call, and an
// apostrophe begins no text.
func (d docBlocks) insideCall(content []byte, f *findings.Finding) bool {
	at := min(lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn), len(content))
	b := sort.SearchInts(d.starts, at+1) - 1
	code := d.fenced[b]
	var open []bool // for each bracket still open: does it hold arguments or an object?
	for i := max(d.starts[b], at-maxToolList); i < at; i++ {
		switch c := content[i]; c {
		case '"', '\'':
			if code {
				i = endOfText(content, i, at)
			}
		case '(':
			before := content[:i]
			if code {
				before = bytes.TrimRight(before, " \t")
			}
			open = append(open, len(before) > 0 && endsName(before[len(before)-1]))
		case '{':
			open = append(open, i == 0 || content[i-1] != '$') // ${NAME} is a variable
		case '[':
			open = append(open, false)
		case ')', '}', ']':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
		}
	}
	for _, call := range open {
		if call {
			return true
		}
	}
	return false
}

func endsName(b byte) bool { return isWordByte(b) || b == ')' || b == ']' || b == '>' }

// endOfText is where the text that begins with the quote at i ends, on its line
// and before to; i when it does not.
func endOfText(content []byte, i, to int) int {
	for k := i + 1; k < to && content[k] != '\n'; k++ {
		switch content[k] {
		case '\\':
			k++
		case content[i]:
			return k
		}
	}
	return i
}
