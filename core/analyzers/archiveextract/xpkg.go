package archiveextract

import (
	"go/ast"
	"path"
	"sort"
	"strings"

	"github.com/nox-hq/nox/core/source"
)

// goSource is one Go file the scan read, held until every file of the tree
// has been read: a check may live in another package of the module (#1505).
type goSource struct {
	path    string
	content []byte
}

// xpkg is the Go code the scan read, by package directory, so a function of
// another package is read where it is called.
//
// No module is resolved: nox reads only the tree it was handed, so an import
// path is matched to a package by its tail (example.test/a/box is the
// directory box). An import of a package the tree does not hold resolves to
// nothing, and the call is judged as a call it cannot read.
type xpkg struct {
	dirs  []string // package directories, longest first
	funcs map[string]map[string]*ast.FuncDecl
}

// indexPackages groups the Go files the scan read by their package directory.
func indexPackages(files []goSource) *xpkg {
	x := &xpkg{funcs: map[string]map[string]*ast.FuncDecl{}}
	for _, f := range files {
		if source.IsTestPath(f.path) {
			continue
		}
		file, _ := source.ParseGoFile(f.path, f.content)
		if file == nil {
			continue
		}
		dir := path.Dir(f.path)
		pkg := x.funcs[dir]
		if pkg == nil {
			pkg = map[string]*ast.FuncDecl{}
			x.funcs[dir] = pkg
			x.dirs = append(x.dirs, dir)
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil { // a method is found by the name it is called with
				pkg[fd.Name.Name] = fd
			} else {
				pkg["#"+fd.Name.Name] = fd
			}
		}
	}
	// Longest directory first: an import path is matched by its tail, and the
	// most specific package wins.
	sort.Slice(x.dirs, func(i, j int) bool {
		if len(x.dirs[i]) != len(x.dirs[j]) {
			return len(x.dirs[i]) > len(x.dirs[j])
		}
		return x.dirs[i] < x.dirs[j]
	})
	return x
}

// packageOf returns the functions the scanned tree declares in the package an
// import path names, or nil when the tree does not hold that package.
func (x *xpkg) packageOf(importPath string) map[string]*ast.FuncDecl {
	if x == nil || importPath == "" {
		return nil
	}
	for _, dir := range x.dirs {
		if importPath == dir || strings.HasSuffix(importPath, "/"+dir) {
			return x.funcs[dir]
		}
	}
	return nil
}
