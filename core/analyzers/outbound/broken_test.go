package outbound

import (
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

func FuzzScanFile(f *testing.F) {
	for _, tc := range slices.Concat(javaShapeCases(), noRequestCases(), behindBracesCases(), kotlinCases(), whichValueCases(), checkBodyCases(), parsedURLCases()) {
		f.Add(tc.path, []byte(tc.src))
	}
	f.Fuzz(func(_ *testing.T, path string, content []byte) {
		ScanFile(path, lexctx.LangFromPath(path), content)
	})
}
