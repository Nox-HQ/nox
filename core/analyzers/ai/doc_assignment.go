package ai

import (
	"bytes"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// insideCall reports whether a match in a document stands in the arguments of a
// call or in an object, as `max_tokens=1000000` does in an example that calls a
// model. `export TOOL_MAX_TOKENS=500000` stands in neither: it sets a budget
// (#1553).
//
// It reads from the beginning of the code block, or of the paragraph where
// there is none. A bracket in a sentence is no call: that one has its name
// directly before it.
func insideCall(content []byte, f *findings.Finding) bool {
	at := min(lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn), len(content))
	var open []bool // for each bracket still open: does it hold arguments or an object?
	for i := blockStart(content, at); i < at; i++ {
		switch content[i] {
		case '(':
			open = append(open, i > 0 && (isWordByte(content[i-1]) || content[i-1] == ')' || content[i-1] == ']' || content[i-1] == '>'))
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

// blockStart is where the fenced code block around at begins, or the paragraph
// when at stands in none.
func blockStart(content []byte, at int) int {
	fenced, fence, paragraph := false, 0, 0
	for from := 0; from < at; {
		end := bytes.IndexByte(content[from:], '\n')
		if end < 0 || from+end >= at {
			break
		}
		line := bytes.TrimSpace(content[from : from+end])
		from += end + 1
		if bytes.HasPrefix(line, []byte("```")) || bytes.HasPrefix(line, []byte("~~~")) {
			fenced, fence = !fenced, from
			paragraph = from
		}
		if len(line) == 0 {
			paragraph = from
		}
	}
	if fenced {
		return fence
	}
	return paragraph
}
