// Package srcfile reads source files for analyzers.
//
// An analyzer asks for the line of every finding, and lexctx answers from an
// index only for a file that is pinned; without one it counts the lines from
// the top of the file each time, so a file full of findings costs time with
// the square of its size (#1421). Reading a file through a Reader pins it, so
// no analyzer has to remember to.
package srcfile

import (
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nox-hq/nox/core/lexctx"
)

// Reader reads files and pins what it read (see lexctx.Pin). The zero value is
// ready to use. Close it when the analyzer is done with the contents. A Reader
// belongs to one goroutine: files scanned in parallel take one each.
type Reader struct {
	path string   // the file Next read last
	last func()   // releases the file Next read
	kept []func() // release the files Keep kept
}

// Next reads a file and releases the one Next read before: for an analyzer
// that finishes one file before it opens another.
func (r *Reader) Next(path string) ([]byte, error) {
	if r.last != nil {
		r.last()
		r.last = nil
	}
	content, err := os.ReadFile(path) //nolint:gosec // the path came from the scan's own discovery walk
	if err != nil {
		return nil, err
	}
	r.path, r.last = path, lexctx.Pin(content)
	return content, nil
}

// Keep leaves the file Next read last pinned until Close: for an analyzer that
// collects its files first and reports on them afterwards.
func (r *Reader) Keep() {
	if r.last != nil {
		r.kept = append(r.kept, r.last)
		r.last = nil
	}
}

// Panic is a panic of an analyzer, with the file it was reading.
type Panic struct {
	Path  string // as Next was given it
	Value any    // what the analyzer panicked with; it may quote the file
	At    string // the function and line of nox that panicked
}

// Close releases every file still pinned. The contents stay valid. Deferred, it
// turns a panic into a *Panic, so that whoever recovers it knows the file.
func (r *Reader) Close() {
	if v := recover(); v != nil {
		p, ok := v.(*Panic)
		if !ok {
			p = &Panic{Path: r.path, Value: v, At: panickedAt()}
		}
		defer panic(p)
	}
	if r.last != nil {
		r.last()
	}
	for _, release := range r.kept {
		release()
	}
	*r = Reader{}
}

// Quote is regexp.QuoteMeta for text of a file. A pattern has to be valid UTF-8 and
// a file need not be: a Latin-1 name in a pattern panicked. The replacement
// character matches the byte it stands for.
func Quote(text string) string {
	if !utf8.ValidString(text) {
		text = string([]rune(text))
	}
	return regexp.QuoteMeta(text)
}

// panickedAt is the innermost function of nox on the stack of the panic that is
// being recovered.
func panickedAt() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for panicked := false; ; {
		f, more := frames.Next()
		if panicked && strings.Contains(f.Function, "/nox/core") {
			return f.Function[strings.LastIndexByte(f.Function, '/')+1:] + ":" + strconv.Itoa(f.Line)
		}
		panicked = panicked || f.Function == "runtime.gopanic"
		if !more {
			return ""
		}
	}
}
