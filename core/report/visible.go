package report

import (
	"strconv"
	"strings"
	"unicode"
)

// Visible is text of a scanned repository, a path or a message that quotes one, as it
// may stand in a line of a log: characters that do not print, a line break above all,
// are written out. A CI service reads its log line by line, and takes some lines for
// commands.
func Visible(text string) string {
	if !strings.ContainsFunc(text, hidden) {
		return text
	}
	var b strings.Builder
	for _, r := range text {
		if hidden(r) {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func hidden(r rune) bool { return !unicode.IsPrint(r) }
