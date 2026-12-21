package archiveextract

import (
	"slices"
	"testing"
)

type hit struct {
	rule string
	line int
}

func goHits(path, src string) []hit {
	var out []hit
	for _, f := range ScanGo(path, []byte(src)) {
		out = append(out, hit{f.RuleID, f.Location.StartLine})
	}
	return out
}

const zipNoCheck = `package x

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func unzip(src, dst string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		p := filepath.Join(dst, f.Name)
		out, err := os.Create(p)
		if err != nil {
			return err
		}
		rc, _ := f.Open()
		_, _ = io.Copy(out, rc)
	}
	return nil
}
`

const zipPrefixCheck = `package x

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func unzip(r *zip.Reader, dst string) error {
	for _, f := range r.File {
		p := filepath.Join(dst, f.Name)
		if !strings.HasPrefix(p, filepath.Clean(dst)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal path %s", p)
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
	}
	return nil
}
`

// Textual containment, and the same extraction creates links: the shape a
// textual check cannot confine.
const tarRelCheckWithLinks = `package x

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func untar(r io.Reader, dst string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		target := filepath.Join(dst, filepath.Clean(hdr.Name))
		rel, err := filepath.Rel(dst, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeReg:
			f, _ := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o644)
			_, _ = io.Copy(f, tr)
		case tar.TypeSymlink:
			_ = os.Symlink(hdr.Linkname, target)
		}
	}
}
`

// The check and the write live in helpers, as in nox's own registry code
// before 1.73.0.
const tarHelpersWithLinks = `package x

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func extract(src, dst string) error {
	f, _ := os.Open(src)
	gz, _ := gzip.NewReader(f)
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil
		}
		if err := validate(hdr, dst); err != nil {
			return err
		}
		target := filepath.Join(dst, filepath.Clean(hdr.Name))
		switch hdr.Typeflag {
		case tar.TypeReg:
			if err := writeFile(target, tr); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		}
	}
}

func validate(hdr *tar.Header, dst string) error {
	rel, err := filepath.Rel(dst, filepath.Join(dst, hdr.Name))
	if err != nil || strings.HasPrefix(rel, "..") {
		return err
	}
	return nil
}

func writeFile(target string, r io.Reader) error {
	tmp := target + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, _ = io.Copy(f, r)
	return os.Rename(tmp, target)
}
`

const tarRelCheckNoLinks = `package x

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
)

func untar(tr *tar.Reader, dst string) error {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil
		}
		if !filepath.IsLocal(hdr.Name) {
			continue
		}
		f, _ := os.Create(filepath.Join(dst, hdr.Name))
		_, _ = io.Copy(f, tr)
	}
}
`

const tarRoot = `package x

import (
	"archive/tar"
	"io"
	"os"
	"path/filepath"
)

func untar(tr *tar.Reader, dst string) error {
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil
		}
		name := filepath.Clean(hdr.Name)
		switch hdr.Typeflag {
		case tar.TypeReg:
			f, _ := root.Create(name)
			_, _ = io.Copy(f, tr)
		case tar.TypeSymlink:
			_ = root.Symlink(hdr.Linkname, name)
		}
	}
}
`

const zipBase = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func flatten(r *zip.Reader, dst string) {
	for _, f := range r.File {
		_ = os.WriteFile(filepath.Join(dst, filepath.Base(f.Name)), nil, 0o644)
	}
}
`

const zipSecureJoin = `package x

import (
	"archive/zip"
	"os"

	securejoin "github.com/cyphar/filepath-securejoin"
)

func unzip(r *zip.Reader, dst string) {
	for _, f := range r.File {
		p, _ := securejoin.SecureJoin(dst, f.Name)
		_ = os.MkdirAll(p, 0o755)
	}
}
`

const zipEntryParam = `package x

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
)

func extractOne(f *zip.File, dst string) error {
	out, err := os.Create(filepath.Join(dst, f.Name))
	if err != nil {
		return err
	}
	rc, _ := f.Open()
	_, err = io.Copy(out, rc)
	return err
}
`

const notAnArchive = `package x

import (
	"archive/zip"
	"database/sql"
	"os"
	"path/filepath"
)

var _ zip.File

func dump(rows *sql.Rows, dst string) {
	for rows.Next() {
		var name string
		_ = rows.Scan(&name)
		_ = os.WriteFile(filepath.Join(dst, name), nil, 0o644)
	}
}
`

// Another type's Next() in a file that imports archive/zip.
const otherIterator = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

var _ zip.File

type item struct{ Name string }
type iter struct{}

func (iter) Next() (item, error) { return item{}, nil }

func save(it iter, dst string) {
	for {
		v, err := it.Next()
		if err != nil {
			return
		}
		_ = os.WriteFile(filepath.Join(dst, v.Name), nil, 0o644)
	}
}
`

// Links created with no containment at all: the missing check is reported.
const tarNoCheckWithLinks = `package x

import (
	"archive/tar"
	"os"
	"path/filepath"
)

func untar(tr *tar.Reader, dst string) {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return
		}
		target := filepath.Join(dst, hdr.Name)
		if hdr.Typeflag == tar.TypeSymlink {
			_ = os.Symlink(hdr.Linkname, target)
			continue
		}
		_ = os.MkdirAll(target, 0o755)
	}
}
`

// The links are created in a helper the loop hands the entry's path to.
const tarLinkHelper = `package x

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
)

func untar(tr *tar.Reader, dst string) {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return
		}
		target := filepath.Join(dst, hdr.Name)
		if !strings.HasPrefix(target, dst+string(os.PathSeparator)) {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink {
			makeLink(hdr.Linkname, target)
			continue
		}
		_ = os.MkdirAll(target, 0o755)
	}
}

func makeLink(old, name string) { _ = os.Symlink(old, name) }
`

func TestGoArchiveExtraction(t *testing.T) {
	for _, c := range []struct {
		name, path, src string
		want            []hit
	}{
		{"zip with no containment", "unzip.go", zipNoCheck, []hit{{RuleNoContainment, 18}}},
		{"zip entry parameter, no containment", "extract.go", zipEntryParam, []hit{{RuleNoContainment, 11}}},
		{"tar links, no containment", "untar.go", tarNoCheckWithLinks, []hit{{RuleNoContainment, 17}}},
		{"tar textual check and links", "untar.go", tarRelCheckWithLinks, []hit{{RuleTextualWithLinks, 25}}},
		{"tar check and write in helpers, links in the loop", "extract.go", tarHelpersWithLinks, []hit{{RuleTextualWithLinks, 27}}},
		{"tar textual check, links made in a helper", "untar.go", tarLinkHelper, []hit{{RuleTextualWithLinks, 21}}},
		// Not reported.
		{"zip with a prefix check, no links", "unzip.go", zipPrefixCheck, nil},
		{"tar IsLocal, no links", "untar.go", tarRelCheckNoLinks, nil},
		{"tar through os.Root", "untar.go", tarRoot, nil},
		{"zip base name only", "flatten.go", zipBase, nil},
		{"zip securejoin", "unzip.go", zipSecureJoin, nil},
		{"another iterator's Next", "save.go", otherIterator, nil},
		{"rows.Next is not an archive", "dump.go", notAnArchive, nil},
		{"test file", "unzip_test.go", zipNoCheck, nil},
		{"testdata", "testdata/unzip.go", zipNoCheck, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := goHits(c.path, c.src); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// Shapes from the review of #1391: checks and writes in methods, a check in
// the caller of a helper that writes, a path from a call nox cannot see
// into, and links resolved before the check.
const checkInMethod = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
)

type extractor struct{ dst string }

func (e *extractor) safe(name string) (string, bool) {
	p := filepath.Join(e.dst, name)
	return p, strings.HasPrefix(p, filepath.Clean(e.dst)+string(os.PathSeparator))
}

func (e *extractor) run(r *zip.Reader) {
	for _, f := range r.File {
		p, ok := e.safe(f.Name)
		if !ok {
			continue
		}
		_ = os.MkdirAll(p, 0o755)
	}
}
`

const writeInMethod = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

type extractor struct{ dst string }

func (e *extractor) write(p string) { _, _ = os.Create(p) }

func (e *extractor) run(r *zip.Reader) {
	for _, f := range r.File {
		e.write(filepath.Join(e.dst, f.Name))
	}
}
`

const callerChecks = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func all(r *zip.Reader, dst string) {
	for _, f := range r.File {
		if !filepath.IsLocal(f.Name) {
			continue
		}
		one(f, dst)
	}
}

func one(f *zip.File, dst string) {
	_, _ = os.Create(filepath.Join(dst, f.Name))
}
`

const callerDoesNotCheck = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func all(r *zip.Reader, dst string) {
	for _, f := range r.File {
		one(f, dst)
	}
}

func one(f *zip.File, dst string) {
	_, _ = os.Create(filepath.Join(dst, f.Name))
}
`

const joinInAnotherFile = `package x

import (
	"archive/zip"
	"os"
)

func unzip(r *zip.Reader, dst string) error {
	for _, f := range r.File {
		p, err := safeJoin(dst, f.Name)
		if err != nil {
			return err
		}
		_ = os.MkdirAll(p, 0o755)
	}
	return nil
}
`

const joinInAnotherPackage = `package x

import (
	"archive/zip"
	"os"

	"example.com/app/internal/pathutil"
)

func unzip(r *zip.Reader, dst string) error {
	for _, f := range r.File {
		p, err := pathutil.SafeJoin(dst, f.Name)
		if err != nil {
			return err
		}
		_ = os.MkdirAll(p, 0o755)
	}
	return nil
}
`

// A helper in this file that joins without checking is seen, and reported.
const joinHelperInFile = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func join(dst, name string) string { return filepath.Join(dst, name) }

func unzip(r *zip.Reader, dst string) {
	for _, f := range r.File {
		_ = os.MkdirAll(join(dst, f.Name), 0o755)
	}
}
`

// A call nox cannot read, handed only the name, cannot confine the path to
// the destination: the join after it is still unchecked.
const unseenNameOnly = `package x

import (
	"archive/zip"
	"os"
	"path/filepath"
)

func unzip(r *zip.Reader, dst string) {
	for _, f := range r.File {
		_ = os.MkdirAll(filepath.Join(dst, normalize(f.Name)), 0o755)
	}
}
`

const linksResolved = `package x

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
)

func untar(tr *tar.Reader, dst string) {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return
		}
		target := filepath.Join(dst, hdr.Name)
		dir, err := filepath.EvalSymlinks(filepath.Dir(target))
		if err != nil || !strings.HasPrefix(dir+string(os.PathSeparator), dst+string(os.PathSeparator)) {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink {
			_ = os.Symlink(hdr.Linkname, target)
			continue
		}
		_, _ = os.Create(target)
	}
}
`

func TestGoArchiveExtractionAcrossCalls(t *testing.T) {
	for _, c := range []struct {
		name, src string
		want      []hit
	}{
		{"check in a method", checkInMethod, nil},
		{"write in a method", writeInMethod, []hit{{RuleNoContainment, 15}}},
		{"caller checks, helper writes", callerChecks, nil},
		{"caller does not check", callerDoesNotCheck, []hit{{RuleNoContainment, 11}}},
		{"join from another file of the package", joinInAnotherFile, nil},
		{"join from another package", joinInAnotherPackage, nil},
		{"join helper in this file without a check", joinHelperInFile, []hit{{RuleNoContainment, 13}}},
		{"links resolved before the check", linksResolved, nil},
		{"unseen call given the name only", unseenNameOnly, []hit{{RuleNoContainment, 11}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := goHits("x.go", c.src); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
