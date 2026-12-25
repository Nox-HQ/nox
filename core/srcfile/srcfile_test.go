package srcfile_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/nox-hq/nox/core/internal/workcount"
	"github.com/nox-hq/nox/core/lexctx"
	"github.com/nox-hq/nox/core/srcfile"
)

// pinned reports whether content is served from an index: a second question
// about it then reads next to nothing. Not parallel: workcount is process-wide.
func pinned(content []byte) bool {
	lexctx.LineForOffset(content, len(content))
	stop := workcount.Start()
	lexctx.LineForOffset(content, len(content))
	return stop()[workcount.OffsetWalk] < int64(len(content))
}

func TestReader(t *testing.T) {
	path := func(name string) string {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(strings.Repeat(name+"\n", 100)), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := func(content []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	var r srcfile.Reader
	r.Keep() // nothing read yet
	k1 := read(r.Next(path("k1")))
	r.Keep()
	k2 := read(r.Next(path("k2")))
	r.Keep()
	r.Keep() // twice does no harm
	n1 := read(r.Next(path("n1")))
	if !pinned(n1) {
		t.Error("the file read last is not pinned")
	}
	n2 := read(r.Next(path("n2")))
	if pinned(n1) || !pinned(n2) {
		t.Error("Next must release the file before and pin the new one")
	}
	if _, err := r.Next(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("no error for a missing file")
	}
	if pinned(n2) {
		t.Error("a failed read must still release the file before")
	}
	n3 := read(r.Next(path("n3")))
	if !pinned(k1) || !pinned(k2) {
		t.Error("a kept file must stay pinned until Close")
	}
	r.Close()
	if pinned(k1) || pinned(k2) || pinned(n3) {
		t.Error("Close must release every file")
	}
	r.Close() // twice does no harm
}

// The panic of an analyzer names the file it read, also from a file it kept, and a
// panic that already names one goes on as it is.
func TestReaderPanic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(p, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	caught := func(run func()) (v any) {
		defer func() { v = recover() }()
		run()
		return nil
	}
	inner := func() {
		var r srcfile.Reader
		defer r.Close()
		if _, err := r.Next(p); err != nil {
			t.Error(err)
		}
		panic("odd")
	}
	for name, run := range map[string]func(){"one reader": inner, "one in another": func() {
		var r srcfile.Reader
		defer r.Close()
		inner()
	}} {
		got, ok := caught(run).(*srcfile.Panic)
		if !ok || got.Path != p || got.Value != "odd" || !strings.HasPrefix(got.At, "srcfile_test.TestReaderPanic.") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestQuote(t *testing.T) {
	for text, line := range map[string]string{"a.b": "x a.b = 1", "caf\xe9": "x caf\xe9 = 1", "\xff\xfe": "x \xff\xfe = 1", "é": "x é = 1"} {
		if got := regexp.MustCompile(srcfile.Quote(text) + " =").FindString(line); got != text+" =" {
			t.Errorf("%q in %q: %q", text, line, got)
		}
	}
	if regexp.MustCompile(srcfile.Quote("a.b")).MatchString("axb") {
		t.Error("the text is a pattern")
	}
}
