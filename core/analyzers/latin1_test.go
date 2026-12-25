package analyzers_test

import (
	"fmt"
	"testing"
)

// A source file need not be valid UTF-8, and a pattern built from a name with
// a Latin-1 letter in it does not compile. One such file stopped the whole
// scan, so every analyzer reads its own sample with that byte at every place.
func TestAnalyzersReadLatin1(t *testing.T) {
	for _, c := range crowded {
		t.Run(c.name, func(t *testing.T) {
			src := crowd(c.head, c.line, 1)
			for i := range len(src) + 1 {
				if msg := panicOf(func() { scanCrowded(t, c.a(), c.path, src[:i]+"\xe9"+src[i:]) }); msg != "" {
					t.Fatalf("%q: %s", src[:i]+"\xe9"+src[i:], msg)
				}
			}
		})
	}
}

func panicOf(f func()) (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = fmt.Sprint(r)
		}
	}()
	f()
	return ""
}
