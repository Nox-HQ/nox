package ai

import (
	"bytes"
	"regexp"

	"github.com/nox-hq/nox/core/findings"
	"github.com/nox-hq/nox/core/lexctx"
)

// setsVariable reports whether an AI-017 match in a document sets a variable by a name in
// capitals, as `export TOOL_MAX_TOKENS=500000` does: it sets a budget someone is told
// about (#1553). A call that hands a model such a limit names it max_tokens or maxTokens,
// and that stays reported wherever it stands.
func setsVariable(content []byte, f *findings.Finding) bool {
	at := lexctx.LineColToOffset(content, f.Location.StartLine, f.Location.StartColumn)
	if at < 0 || at >= len(content) {
		return false
	}
	for at > 0 && isWordByte(content[at-1]) {
		at--
	}
	line, _, _ := bytes.Cut(content[at:], []byte("\n"))
	return variableSetRe.Match(line)
}

var variableSetRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*\s*=[^=]`)
