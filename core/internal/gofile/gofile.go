// Package gofile answers what a Go file says about its own build, from its name and its comments.
package gofile

import (
	"go/ast"
	"go/build"
	"io"
	"strings"
)

// Tagged reports a file that is built only on some systems, by a comment or by its name.
func Tagged(name string, f *ast.File) bool {
	for _, group := range f.Comments {
		for _, c := range group.List {
			if c.Pos() < f.Package && (strings.HasPrefix(c.Text, "//go:build") || strings.HasPrefix(c.Text, "// +build") || strings.HasPrefix(c.Text, "//+build")) {
				return true
			}
		}
	}
	none := build.Context{GOOS: "none", GOARCH: "none", Compiler: "gc", OpenFile: func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("package a\n")), nil // only its name is asked about
	}}
	ok, err := none.MatchFile("", name)
	return err != nil || !ok
}

// Special reports a comment that ties a function to something outside the code: //go:linkname,
// //go:wasmexport, //export and the like.
func Special(comment string) bool {
	return strings.HasPrefix(comment, "//go:") || strings.HasPrefix(comment, "//export")
}
