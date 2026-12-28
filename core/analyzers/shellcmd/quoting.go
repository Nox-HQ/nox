package shellcmd

// quoting follows the quotes of the shell through a command, one byte after the other.
type quoting struct {
	in      byte // the quote that is open, 0 for none
	escaped bool // the next byte is one of the text
	outer   []outerQuote
}

// outerQuote is what stands around a command in $(…), which has quotes of its own, or in
// `…`. The latter end at the next backtick, even one in a value within quotes of theirs: in
// is a backtick as long as they are open.
type outerQuote struct {
	in     byte
	parens int // the brackets open in $(…)
}

// read takes the next byte, and the one behind it.
func (q *quoting) read(b, next byte) {
	top := len(q.outer) - 1
	switch {
	case q.escaped:
		q.escaped = false
	case q.in == '\'' && b != '\'': // all of it is text
	case b == '\\':
		q.escaped = true
	case b == '`' && q.in == '`':
		q.in, q.outer = q.outer[top].in, q.outer[:top]
	case q.in == '`':
	case b == '`':
		q.outer, q.in = append(q.outer, outerQuote{in: q.in}), '`'
	case b == '\'' || b == '"':
		switch q.in {
		case 0:
			q.in = b
		case b:
			q.in = 0
		}
	case b == '$' && next == '(':
		q.outer, q.in = append(q.outer, outerQuote{in: q.in}), 0
	case q.in != 0 || top < 0:
	case b == '(':
		q.outer[top].parens++
	case b == ')':
		q.outer[top].parens--
		if q.outer[top].parens == 0 {
			q.in, q.outer = q.outer[top].in, q.outer[:top]
		}
	}
}
