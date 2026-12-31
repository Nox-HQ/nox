package outbound

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/lexctx"
)

// A panic here ends the whole scan without a report. Code that is cut off, or
// whose brackets do not match, is read at every place where it can break.
func TestSSRFInBrokenCode(t *testing.T) {
	scan := func(path, src string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s: panic: %v\n%s", path, r, src)
			}
		}()
		ScanFile(path, lexctx.LangFromPath(path), []byte(src))
	}
	for _, tc := range slices.Concat(javaShapeCases(), noRequestCases(), behindBracesCases(), kotlinCases(), whichValueCases(), checkBodyCases(), parsedURLCases()) {
		scan(tc.path, indentation.ReplaceAllString(tc.src, "\n"))
		for i := range len(tc.src) {
			scan(tc.path, tc.src[:i])
			if !strings.ContainsRune("()[]{}", rune(tc.src[i])) {
				continue
			}
			for _, other := range []string{"", ")", "]", "}", "("} {
				scan(tc.path, tc.src[:i]+other+tc.src[i+1:])
			}
		}
	}
}

var indentation = regexp.MustCompile(`\n[ \t]+`)

func FuzzScanFile(f *testing.F) {
	for _, tc := range slices.Concat(javaShapeCases(), noRequestCases(), behindBracesCases(), kotlinCases(), whichValueCases(), checkBodyCases(), parsedURLCases()) {
		f.Add(tc.path, []byte(tc.src))
		f.Add(tc.path, []byte(indentation.ReplaceAllString(tc.src, "\n")))
	}
	f.Fuzz(func(_ *testing.T, path string, content []byte) {
		ScanFile(path, lexctx.LangFromPath(path), content)
	})
}
