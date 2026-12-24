package srcfile_test

import (
	"os"
	"path/filepath"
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
	k1, k2 := read(r.Keep(path("k1"))), read(r.Keep(path("k2")))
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
	if _, err := r.Keep(filepath.Join(t.TempDir(), "missing")); err == nil {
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
