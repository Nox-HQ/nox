package lexctx

// scanKotlin walks Kotlin source and classifies each byte as code, string, or
// comment. It recognizes the lexical constructs that carry secret/blob false
// positives in Kotlin and treats everything else as code. Kotlin's grammar has
// three gotchas a Go/Java-style scanner gets wrong, and this scanner handles
// each explicitly:
//
//   - Comments: `//` line comments (incl. the KDoc form `/** ... */`, which lexes
//     as an ordinary block comment) run to end of line, and `/* ... */` block
//     comments that NEST. Unlike Go/Java, an inner `/*` opens a nested comment
//     whose matching `*/` does NOT close the outer one; scanKotlinBlockComment
//     tracks depth so commented-out code containing `/*`…`*/` is fully consumed.
//
//   - Strings: ordinary `"..."` with backslash escapes (`\"`, `\\`, `\$`) and
//     values, `$name` and `${expr}`. The name or expression is code, the text and
//     the markers around it are string (#1455). An ordinary string is closed at
//     the matching unescaped `"` or defensively at a newline (a Kotlin ordinary
//     string may not span a line), so a runaway quote cannot swallow real code.
//
//   - Raw strings `"""..."""`: opened and closed by a run of three `"`, may span
//     many lines, and process NO escapes — a backslash and a `//` are literal and
//     a single interior `"` (or a pair) does not close the literal. Values are
//     placed in them as in ordinary strings. This is the
//     usual carrier of a base64/data-URI blob or a multi-line SQL string.
//
//   - Char literals `'x'` with backslash escapes, closed at the matching `'` or
//     defensively at a newline.
//
// Like the other scanners it emits strictly increasing, contiguous spans into a
// regionBuilder so the returned regions are gap-free and cover [0, len(content)).
func scanKotlin(content []byte) []Region {
	var b regionBuilder
	i := 0
	n := len(content)
	var open []kotlinText // the texts whose ${ } the scan is in, the innermost last
	for i < n {
		c := content[i]
		switch {
		case c == '/' && i+1 < n && content[i+1] == '/':
			start := i
			for i < n && content[i] != '\n' {
				i++
			}
			b.emit(start, i, KindComment)
		case c == '/' && i+1 < n && content[i+1] == '*':
			end := scanKotlinBlockComment(content, i+2)
			b.emit(i, end, KindComment)
			i = end
		case c == '"' && i+2 < n && content[i+1] == '"' && content[i+2] == '"':
			i = scanKotlinText(content, i, i+3, kotlinText{raw: true}, &open, &b)
		case c == '"':
			i = scanKotlinText(content, i, i+1, kotlinText{}, &open, &b)
		case c == '{' && len(open) > 0:
			open[len(open)-1].depth++
			b.emit(i, i+1, KindCode)
			i++
		case c == '}' && len(open) > 0 && open[len(open)-1].depth > 0:
			open[len(open)-1].depth--
			b.emit(i, i+1, KindCode)
			i++
		case c == '}' && len(open) > 0:
			t := open[len(open)-1]
			open = open[:len(open)-1]
			i = scanKotlinText(content, i, i+1, t, &open, &b)
		case c == '\'':
			end := scanKotlinChar(content, i)
			b.emit(i, end, KindString)
			i = end
		default:
			b.emit(i, i+1, KindCode)
			i++
		}
	}
	return b.finish(n)
}

// scanKotlinBlockComment returns the offset just past a `/* ... */` block comment
// whose body begins at bodyStart (i.e. just after the opening `/*`). Kotlin block
// comments NEST: each inner `/*` increments depth and each `*/` decrements it; the
// comment ends only when depth returns to zero. An unterminated comment runs to
// EOF.
func scanKotlinBlockComment(content []byte, bodyStart int) int {
	n := len(content)
	depth := 1
	i := bodyStart
	for i < n {
		if content[i] == '/' && i+1 < n && content[i+1] == '*' {
			depth++
			i += 2
			continue
		}
		if content[i] == '*' && i+1 < n && content[i+1] == '/' {
			depth--
			i += 2
			if depth == 0 {
				return i
			}
			continue
		}
		i++
	}
	return n
}

// kotlinText is a string literal: raw is `"""`, depth counts the braces open in the
// expression of its `${ }`.
type kotlinText struct {
	raw   bool
	depth int
}

// scanKotlinText classifies a string literal, or the rest of one after a `${ }`. Its
// opening is at from, its text at i. It returns the offset past the literal, or past
// a `${`: the literal is then added to open, and the scan goes on with code.
//
// An ordinary string honors escapes and ends at a newline at the latest. A raw one
// has no escapes, may span lines, and is closed by the first run of three `"`.
func scanKotlinText(content []byte, from, i int, t kotlinText, open *[]kotlinText, b *regionBuilder) int {
	n := len(content)
	for i < n {
		switch c := content[i]; {
		case c == '\\' && !t.raw:
			i++ // what is escaped is text
		case c == '\n' && !t.raw:
			b.emit(from, i, KindString)
			return i
		case c == '"' && !t.raw:
			b.emit(from, i+1, KindString)
			return i + 1
		case c == '"' && i+2 < n && content[i+1] == '"' && content[i+2] == '"':
			b.emit(from, i+3, KindString)
			return i + 3
		case c == '$' && i+1 < n && content[i+1] == '{':
			b.emit(from, i+2, KindString)
			*open = append(*open, kotlinText{raw: t.raw})
			return i + 2
		case c == '$' && i+1 < n && (asciiIdentStart(content[i+1]) || content[i+1] >= 0x80):
			b.emit(from, i+1, KindString)
			from = i + 1
			for i+1 < n && (asciiIdentPart(content[i+1]) || content[i+1] >= 0x80) {
				i++
			}
			b.emit(from, i+1, KindCode)
			from = i + 1
		}
		i++
	}
	b.emit(from, n, KindString)
	return n
}

// scanKotlinChar returns the offset just past a character literal `'...'` opening
// at content[start]. Backslash escapes are honored (an escaped quote stays inside
// the literal), the literal is closed at the matching quote, and a real newline
// ends the scan defensively so a stray apostrophe cannot swallow code.
func scanKotlinChar(content []byte, start int) int {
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
