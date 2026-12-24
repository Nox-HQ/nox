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

	"github.com/nox-hq/nox/core/lexctx"
)

// Reader reads files and pins what it read (see lexctx.Pin). The zero value is
// ready to use. Close it when the analyzer is done with the contents. A Reader
// belongs to one goroutine: files scanned in parallel take one each.
type Reader struct {
	last func()   // releases the file Next read
	kept []func() // release the files Keep read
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
	r.last = lexctx.Pin(content)
	return content, nil
}

// Keep reads a file that stays pinned until Close: for an analyzer that
// collects its files first and reports on them afterwards.
func (r *Reader) Keep(path string) ([]byte, error) {
	content, err := os.ReadFile(path) //nolint:gosec // the path came from the scan's own discovery walk
	if err != nil {
		return nil, err
	}
	r.kept = append(r.kept, lexctx.Pin(content))
	return content, nil
}

// Close releases every file still pinned. The contents stay valid.
func (r *Reader) Close() {
	if r.last != nil {
		r.last()
	}
	for _, release := range r.kept {
		release()
	}
	*r = Reader{}
}
