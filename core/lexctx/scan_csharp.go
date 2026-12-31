package lexctx

// scanCSharp walks C# source and classifies each byte as code, string, or
// comment. C# is lexically close to Go/Java but carries a richer string family
// that dominates its secret/blob false positives:
//
//   - `//` line comments and `///` documentation comments (both run to end of
//     line — a `///` is just a `//` for our purposes), and `/* ... */` block
//     comments. C# block comments do NOT nest, so the FIRST `*/` closes them
//     (scanBlockComment, shared with the Go/JS scanners, encodes exactly this).
//   - ordinary string literals `"..."` with backslash escapes (`\"`, `\\`),
//     closed at the matching quote or defensively at a newline.
//   - verbatim string literals `@"..."`: NO backslash escapes (a `\` is a
//     literal byte and does NOT escape the closing quote), a doubled `""` is a
//     literal quote (not a close), and they CAN span many lines — this is the
//     usual carrier of a base64/data-URI blob or a Windows path.
//   - interpolated strings `$"..."` (escapes like an ordinary string), verbatim
//     `$@"..."` / `@$"..."` and raw `$"""..."""`. The expression in `{ }` is code,
//     the text, the braces and a format (`:N2`) are string (#1455). `{{` and `}}`
//     are plain braces; after `$$` an expression stands in `{{ }}`, and so on.
//   - raw string literals `"""..."""` (C# 11): a run of three-or-more double
//     quotes opens the literal, which is closed by a run of the SAME length,
//     may span many lines, and treats interior quotes and `//` as literal.
//   - character literals `'x'` with backslash escapes, closed at the matching
//     `'` or defensively at a newline.
//
// Like the other scanners it emits strictly increasing, contiguous spans into a
// regionBuilder so the returned regions are gap-free and cover [0, len(content)).
func scanCSharp(content []byte) []Region {
	var b regionBuilder
	i := 0
	n := len(content)
	var open []csharpText // the texts whose { } the scan is in, the innermost last
	for i < n {
		c := content[i]
		if len(open) > 0 {
			t := &open[len(open)-1]
			if t.endsAt(content, i) {
				closed := *t
				open = open[:len(open)-1]
				i = scanCSharpFormat(content, i, closed, &open, &b)
				continue
			}
			t.count(c)
		}
		if t, body, ok := csharpInterpolated(content, i); ok {
			i = scanCSharpText(content, i, body, t, &open, &b)
			continue
		}
		switch {
		case c == '/' && i+1 < n && content[i+1] == '/':
			// `//` line comment and `///` doc comment both run to end of line.
			start := i
			for i < n && content[i] != '\n' {
				i++
			}
			b.emit(start, i, KindComment)
		case c == '/' && i+1 < n && content[i+1] == '*':
			end := scanBlockComment(content, i+2)
			b.emit(i, end, KindComment)
			i = end
		case c == '"' && i+2 < n && content[i+1] == '"' && content[i+2] == '"':
			// Raw string literal `"""..."""` (C# 11): three-or-more quotes.
			end := scanCSharpRawString(content, i)
			b.emit(i, end, KindString)
			i = end
		case c == '@' && i+1 < n && content[i+1] == '"':
			// Verbatim string `@"..."`.
			end := scanCSharpVerbatim(content, i+2)
			b.emit(i, end, KindString)
			i = end
		case c == '"':
			// Ordinary string literal `"..."`.
			end := scanCSharpQuoted(content, i+1)
			b.emit(i, end, KindString)
			i = end
		case c == '\'':
			end := scanCSharpChar(content, i)
			b.emit(i, end, KindString)
			i = end
		default:
			b.emit(i, i+1, KindCode)
			i++
		}
	}
	return b.finish(n)
}

// csharpText is an interpolated string literal: how it ends, and where the scan is in
// the expression of its `{ }`.
type csharpText struct {
	verbatim bool // `$@"`: no escapes, `""` is a quote
	quotes   int  // of a raw literal, 3 or more; else 0
	braces   int  // that open an expression: the number of `$` of a raw literal, else 1
	depth    int  // brackets open in the expression
	alias    bool // the next byte is the second `:` of `::`
}

// csharpInterpolated reports an interpolated string literal that opens at i, and
// where its text begins.
func csharpInterpolated(content []byte, i int) (t csharpText, body int, ok bool) {
	n := len(content)
	j := i
	for j < n && content[j] == '$' {
		j++
	}
	dollars := j - i
	if j < n && content[j] == '@' && dollars < 2 {
		t.verbatim = true
		j++
		if dollars == 0 && j < n && content[j] == '$' {
			dollars = 1
			j++
		}
	}
	if dollars == 0 || j >= n || content[j] != '"' {
		return t, 0, false
	}
	t.braces = 1
	run := j
	for run < n && content[run] == '"' {
		run++
	}
	if !t.verbatim && run-j >= 3 {
		t.quotes, t.braces = run-j, dollars
		return t, run, true
	}
	return t, j + 1, true
}

// endsAt reports whether the expression ends at i: with the literal's closing braces,
// or with the `:` of a format.
func (t *csharpText) endsAt(content []byte, i int) bool {
	if t.depth > 0 {
		return false
	}
	if content[i] == ':' {
		if t.alias {
			t.alias = false
			return false
		}
		t.alias = i+1 < len(content) && content[i+1] == ':'
		return !t.alias
	}
	return content[i] == '}'
}

func (t *csharpText) count(c byte) {
	switch c {
	case '(', '[', '{':
		t.depth++
	case ')', ']', '}':
		t.depth = max(t.depth-1, 0)
	}
}

// scanCSharpFormat classifies what follows an expression, a format and the closing
// braces, and the text after it.
func scanCSharpFormat(content []byte, from int, t csharpText, open *[]csharpText, b *regionBuilder) int {
	i, n := from, len(content)
	for i < n && content[i] != '}' && content[i] != '"' && (content[i] != '\n' || t.quotes > 0 || t.verbatim) {
		i++
	}
	for k := 0; k < t.braces && i < n && content[i] == '}'; k++ {
		i++
	}
	return scanCSharpText(content, from, i, t, open, b)
}

// scanCSharpText classifies an interpolated string literal, or the rest of one after
// a `{ }`. Its opening is at from, its text at i. It returns the offset past the
// literal, or past the `{` of an expression: the literal is then added to open, and
// the scan goes on with code. An ordinary literal ends at a newline at the latest.
func scanCSharpText(content []byte, from, i int, t csharpText, open *[]csharpText, b *regionBuilder) int {
	n := len(content)
	plain := !t.verbatim && t.quotes == 0
	for i < n {
		c := content[i]
		if c == '\\' && plain {
			i += 2
			continue
		}
		if c == '\n' && plain {
			b.emit(from, i, KindString)
			return i
		}
		if c != '"' && c != '{' {
			i++
			continue
		}
		run := i
		for run < n && content[run] == c {
			run++
		}
		length := run - i
		switch {
		case c == '"' && t.quotes > 0:
			i = run
			if length < t.quotes {
				continue
			}
		case c == '"' && t.verbatim && length%2 == 0:
			i = run
			continue
		case c == '"' && t.verbatim:
			i = run
		case c == '"':
			i++
		case t.quotes == 0 && length%2 == 0, length < t.braces:
			i = run
			continue
		default:
			b.emit(from, run, KindString)
			*open = append(*open, t)
			return run
		}
		b.emit(from, i, KindString)
		return i
	}
	b.emit(from, n, KindString)
	return n
}

// scanCSharpQuoted returns the offset just past an ordinary string literal
// whose body begins at bodyStart (the byte after the opening
// quote). Backslash escapes are honored (`\"`, `\\`); a newline ends the scan
// because a non-verbatim C# string may not span a line, so a runaway quote
// cannot swallow real code.
func scanCSharpQuoted(content []byte, bodyStart int) int {
	n := len(content)
	i := bodyStart
	for i < n {
		switch content[i] {
		case '\\':
			i += 2
			continue
		case '"':
			return i + 1
		case '\n':
			return i
		}
		i++
	}
	return n
}

// scanCSharpVerbatim returns the offset just past a verbatim string literal
// whose body begins at bodyStart (the byte after the
// opening quote). Verbatim strings process NO escapes — a backslash is an
// ordinary byte — a doubled `""` is a literal quote (consumed, not a close),
// and they may span multiple lines. An unterminated verbatim string runs to EOF.
func scanCSharpVerbatim(content []byte, bodyStart int) int {
	n := len(content)
	i := bodyStart
	for i < n {
		if content[i] == '"' {
			if i+1 < n && content[i+1] == '"' {
				i += 2 // doubled quote is a literal quote, not a close
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

// scanCSharpRawString returns the offset just past a raw string literal opening
// at content[start] (which indexes the first of a run of three-or-more `"`).
// The opening run of N quotes is closed by the first run of exactly-N-or-more
// quotes; interior quotes shorter than the delimiter, `//`, and backslashes are
// all literal, and the literal may span many lines. An unterminated raw string
// runs to EOF.
func scanCSharpRawString(content []byte, start int) int {
	n := len(content)
	// Count the opening quote run length (>= 3, guaranteed by the caller).
	open := start
	for open < n && content[open] == '"' {
		open++
	}
	quoteRun := open - start
	i := open
	for i < n {
		if content[i] == '"' {
			runStart := i
			for i < n && content[i] == '"' {
				i++
			}
			if i-runStart >= quoteRun {
				return i // a closing run at least as long as the opener closes it
			}
			continue // a shorter interior run is literal
		}
		i++
	}
	return n
}

// scanCSharpChar returns the offset just past a character literal `'...'`
// opening at content[start]. Backslash escapes are honored (an escaped quote
// stays inside the literal), the literal is closed at the matching quote, and a
// real newline ends the scan defensively so a stray apostrophe cannot swallow
// code.
func scanCSharpChar(content []byte, start int) int {
	n := len(content)
	i := start + 1
	for i < n {
		switch content[i] {
		case '\\':
			i += 2
			continue
		case '\'':
			return i + 1
		case '\n':
			return i
		}
		i++
	}
	return n
}
