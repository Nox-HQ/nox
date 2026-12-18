package engine

import "strings"

// splitJavaBlocks cuts a Java line after each block opening, so dense code
// reads like the one-statement-per-line layout the extractor follows:
//
//	String u(@RequestParam String id){jdbc.update(sql+id);return"u";}
//
// becomes `String u(@RequestParam String id){` and
// `jdbc.update(sql+id);return"u";}`, which splitSemicolons then cuts at each
// `;`. splitSemicolons splits only outside brackets, so a method written on
// one line stayed one statement: no method header was recognised, and nothing
// in the method was analysed.
//
// A line is cut only where it has code after a top-level `{`; a line in the
// usual layout is returned unchanged. Braces inside parentheses or square
// brackets (lambdas passed as arguments, anonymous classes, annotation
// arrays) are left alone, and so are array initializers (`= {`, `] {`, `, {`),
// which are values, not blocks. A lambda body assigned at the top level is cut
// like a method body, as it reads when written over several lines.
func splitJavaBlocks(lines []logicalLine) []logicalLine {
	out := make([]logicalLine, 0, len(lines))
	for _, ll := range lines {
		if len(ll.code) != len(ll.raw) {
			out = append(out, ll)
			continue
		}
		cuts := javaBlockCuts(ll.code)
		if len(cuts) == 0 {
			out = append(out, ll)
			continue
		}
		start := 0
		for _, c := range append(cuts, len(ll.code)) {
			if strings.TrimSpace(ll.code[start:c]) != "" {
				out = append(out, logicalLine{line: ll.line, code: ll.code[start:c], raw: ll.raw[start:c]})
			}
			start = c
		}
	}
	return out
}

// javaBlockCuts returns the offsets just after each top-level block `{` that
// has code after it. A `}` needs no cut of its own: the statement before it
// ends in `;`, where splitSemicolons cuts, and what follows a `}` (`else {`,
// `catch (E e) {`) belongs with it.
func javaBlockCuts(code string) []int {
	var cuts []int
	paren := 0 // ( and [ nesting
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[':
			paren++
		case ')', ']':
			paren--
		case '{':
			if paren == 0 && !javaValueBrace(code[:i]) && strings.TrimSpace(code[i+1:]) != "" {
				cuts = append(cuts, i+1)
			}
		}
	}
	return cuts
}

// javaValueBrace reports whether a `{` preceded by before opens a value — an
// array initializer — rather than a block of statements.
func javaValueBrace(before string) bool {
	b := strings.TrimRight(before, " \t")
	return strings.HasSuffix(b, "=") || strings.HasSuffix(b, "]") ||
		strings.HasSuffix(b, ",") || strings.HasSuffix(b, "{")
}
