package engine

import (
	"bytes"
	"regexp"

	"github.com/nox-hq/nox/core/lexctx"
)

// rubyHeredoc is the opening of a heredoc. Without ~ or quotes a small name is no heredoc:
// `class <<self`.
var rubyHeredoc = regexp.MustCompile("<<(?:~([a-z_]\\w*)|[~-]?([A-Z]\\w*)|[~-]?([\"'`])(\\w+)[\"'`])")

// foldRubyHeredocs writes the text of each heredoc in quotes where it is used, on one line,
// and leaves its own lines empty (#1607):
//
//	Item.find_by_sql(<<~SQL)         Item.find_by_sql("  select '#{v}' ")
//	  select '#{v}'
//	SQL
//
// So it is judged like any other text, and every line keeps its number. Of two heredocs in
// one line, none is folded.
func foldRubyHeredocs(content []byte) []byte {
	if !rubyHeredoc.Match(content) {
		return content
	}
	out, done := make([]byte, 0, len(content)+16), 0
	for _, r := range lexctx.Classify(lexctx.LangRuby, content) {
		// The scanner gives the lines of a heredoc as one text, which starts a line.
		if r.Kind != lexctx.KindString || r.Start <= done || content[r.Start-1] != '\n' {
			continue
		}
		line := bytes.LastIndexByte(content[:r.Start-1], '\n') + 1
		open := rubyHeredoc.FindAllSubmatchIndex(content[line:r.Start], 2)
		if line < done || len(open) != 1 {
			continue
		}
		m := open[0]
		name, quote := []byte(nil), byte('"')
		for _, g := range []int{2, 4, 8} {
			if m[g] >= 0 {
				name = content[line+m[g] : line+m[g+1]]
			}
		}
		if m[6] >= 0 {
			quote = content[line+m[6]]
		}
		end := len(content)
		if nl := bytes.IndexByte(content[r.End:], '\n'); nl >= 0 {
			end = r.End + nl + 1
		}
		if !bytes.Equal(bytes.TrimSpace(content[r.End:end]), name) {
			continue
		}
		text, ok := rubyTextOnOneLine(content[r.Start:r.End], quote)
		if !ok {
			continue
		}
		out = append(out, content[done:line+m[0]]...)
		out = append(append(append(out, quote), text...), quote)
		out = append(out, content[line+m[1]:r.Start]...)
		out = append(out, bytes.Repeat([]byte("\n"), bytes.Count(content[r.Start:end], []byte("\n")))...)
		done = end
	}
	return append(out, content[done:]...)
}

// rubyTextOnOneLine is a text as it may stand between quotes. Between '…' Ruby puts nothing
// in, elsewhere what stands in #{…} stays as it is. It fails if the end of that is unclear.
func rubyTextOnOneLine(text []byte, quote byte) ([]byte, bool) {
	out := bytes.ReplaceAll(bytes.ReplaceAll(text, []byte("\n"), []byte(" ")), []byte("\r"), []byte(" "))
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case quote == '\'':
			if c == '\'' || c == '\\' {
				out[i] = ' '
			}
		case c == '\\':
			i++
			if i < len(out) && out[i] == quote {
				out[i] = ' '
			}
		case c == '#' && i+1 < len(out) && out[i+1] == '{':
			n := rubyValueEnd(out[i+2:])
			if n < 0 {
				return nil, false
			}
			i += 2 + n
		case c == quote:
			out[i] = '\''
		}
	}
	return out, true
}

// rubyValueEnd is where the brace stands that ends #{…}, or -1 if a comment or a text with
// a brace of its own makes that unclear.
func rubyValueEnd(s []byte) int {
	depth := 1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		case '#':
			return -1
		case '"', '\'', '`':
			n := bytes.IndexByte(s[i+1:], s[i])
			if n < 0 || !closesItsBraces(s[i+1:i+1+n]) {
				return -1
			}
			i += 1 + n
		}
	}
	return -1
}

func closesItsBraces(s []byte) bool {
	depth := 0
	for _, c := range s {
		switch c {
		case '{':
			depth++
		case '}':
			depth--
		}
		if depth < 0 {
			return false
		}
	}
	return depth == 0
}
