package shellcmd

// quoting follows the quotes of the shell through a command, one byte after the other.
type quoting struct {
	in    byte // the quote that is open, 0 for none
	outer []outerQuote
}

// outerQuote is what stands around a command in $(…) or `…`, which has quotes of its own.
type outerQuote struct {
	in     byte
	parens int // the brackets open in $(…), -1 for `…`
}

// read takes the next byte, and the one behind it.
func (q *quoting) read(b, next byte) {
	top := len(q.outer) - 1
	switch {
	case q.in == '\'' && b != '\'': // all of it is text
	case b == '\'' || b == '"':
		switch q.in {
		case 0:
			q.in = b
		case b:
			q.in = 0
		}
	case b == '$' && next == '(':
		q.outer, q.in = append(q.outer, outerQuote{in: q.in}), 0
	case b == '`' && top >= 0 && q.outer[top].parens < 0:
		q.in, q.outer = q.outer[top].in, q.outer[:top]
	case b == '`':
		q.outer, q.in = append(q.outer, outerQuote{in: q.in, parens: -1}), 0
	case q.in != 0 || top < 0 || q.outer[top].parens < 0:
	case b == '(':
		q.outer[top].parens++
	case b == ')':
		q.outer[top].parens--
		if q.outer[top].parens == 0 {
			q.in, q.outer = q.outer[top].in, q.outer[:top]
		}
	}
}
