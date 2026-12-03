// The shape of a draw — CRYPTO-002's name-independent signal.
//
// A name says what a value is FOR; the draw itself sometimes says it too. A
// number drawn over six or more decimal digits (`nextInt(100000, 1000000)`,
// `Math.random() * 1_000_000`, `random.randint(100000, 999999)`) is a code, not
// a choice: nobody picks a shard, a retry slot or a colour out of a million.
// The rule uses that as a signal on its own, and as the thing that lets a bare
// `code` accuse — `code` by itself is too ambiguous (status code, country code,
// error code, zip code), but `code = Math.floor(Math.random() * 1000000)` is a
// one-time code. A benign word still vetoes the shape, and a `len(…)`-bounded
// or subscript draw is a pick whatever its range.
//
// The bounds are deliberate. Below 1e5 a range is an ordinary integer; above
// 1e12 it is a nonce, hash or timestamp-sized draw whose name must speak for
// itself.

package weakcrypto

import (
	"regexp"
	"strconv"
	"strings"
)

const (
	codeShapeMin = 1e5
	codeShapeMax = 1e12
)

var (
	numLiteralRe = regexp.MustCompile(`\b\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?[lLnN]?\b`)
	powLiteralRe = regexp.MustCompile(`\b10\s*\*\*\s*(\d+)\b`)
	// A literal that follows the draw's closing parenthesis through `*` or `+`:
	// `Math.random() * 1000000`, `random.random()*10**6`, `rnd.nextInt(9) + 100000`.
	tailLiteralRe = regexp.MustCompile(`^[\s)\]]*[*+]\s*\(?\s*(\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?[lLnN]?\b|10\s*\*\*\s*\d+)`)
)

// isCodeRangeLiteral reports a numeric literal in the code-sized range.
func isCodeRangeLiteral(lit string) bool {
	if p := powLiteralRe.FindStringSubmatch(lit); p != nil {
		n, err := strconv.Atoi(p[1])
		return err == nil && n >= 5 && n <= 12
	}
	lit = strings.ReplaceAll(lit, "_", "")
	lit = strings.TrimRight(lit, "lLnN")
	v, err := strconv.ParseFloat(lit, 64)
	return err == nil && v >= codeShapeMin && v <= codeShapeMax
}

// hasCodeShape reports a numeric draw over a code-sized range, from the draw's
// own argument text and the text that follows its closing parenthesis.
func hasCodeShape(args, tail string) bool {
	for _, lit := range numLiteralRe.FindAllString(args, -1) {
		if isCodeRangeLiteral(lit) {
			return true
		}
	}
	for _, m := range powLiteralRe.FindAllString(args, -1) {
		if isCodeRangeLiteral(m) {
			return true
		}
	}
	if m := tailLiteralRe.FindStringSubmatch(tail); m != nil {
		return isCodeRangeLiteral(m[1])
	}
	return false
}

// shapeOf classifies a draw from its argument and tail text.
func shapeOf(args, tail string) drawShape {
	if hasCodeShape(args, tail) {
		return shapeNumeric
	}
	return shapeNone
}
