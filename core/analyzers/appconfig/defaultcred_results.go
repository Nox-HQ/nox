package appconfig

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"

	"github.com/nox-hq/nox/core/internal/workcount"
)

// Names of results, as a list of them spells them. A value of "pass" is one of
// these and no password where every constant of its block is (#1665).
var resultWords = []string{"pass", "passed", "fail", "failed", "skip", "skipped", "error", "warn", "warning", "unknown", "pending", "flaky", "timeout", "ok"}

// resultListLines returns the lines of a Go file that declare "pass" in a list
// of results: a parenthesised const block in which every constant is a literal
// that says what its own name says after a prefix all of them share, that word
// is a result, and one of them fails or skips. A single constant of any other
// kind beside them, a user, a host, another password, and it is no such list.
func resultListLines(content []byte) map[int]bool {
	workcount.Add(workcount.Lex, len(content))
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", content, parser.SkipObjectResolution)
	lines := map[int]bool{} // never nil: the caller reads the file once
	if err != nil {
		return lines
	}
	for _, d := range file.Decls {
		block, ok := d.(*ast.GenDecl)
		if !ok || block.Tok != token.CONST || !block.Lparen.IsValid() {
			continue
		}
		for _, line := range passLines(fset, block.Specs) {
			lines[line] = true
		}
	}
	return lines
}

// passLines returns the lines that say "pass", or nil if the block is no list
// of results.
func passLines(fset *token.FileSet, specs []ast.Spec) (at []int) {
	prefix, fails := "", false
	for i, s := range specs {
		v, ok := s.(*ast.ValueSpec)
		if !ok || len(v.Names) != 1 || len(v.Values) != 1 {
			return nil
		}
		lit, ok := v.Values[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return nil
		}
		value, err := strconv.Unquote(lit.Value)
		if err != nil {
			return nil
		}
		word := strings.ToLower(value)
		name := v.Names[0].Name
		if !slices.Contains(resultWords, word) || !strings.HasSuffix(strings.ToLower(name), word) {
			return nil
		}
		if p := name[:len(name)-len(word)]; i == 0 {
			prefix = p
		} else if p != prefix {
			return nil
		}
		fails = fails || strings.HasPrefix(word, "fail") || strings.HasPrefix(word, "skip")
		if word == "pass" {
			// The line in the file, whatever a //line directive claims.
			at = append(at, fset.PositionFor(v.Pos(), false).Line)
		}
	}
	if !fails {
		return nil
	}
	return at
}
