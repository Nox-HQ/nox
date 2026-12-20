package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// tarEntry is one entry of a test tar.gz: a regular file, or a symbolic link
// when link is set.
type tarEntry struct {
	name, body, link string
}

func writeTarGz(t *testing.T, entries []tarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(e.body))}
		if e.link != "" {
			h = &tar.Header{Name: e.name, Linkname: e.link, Mode: 0o777, Typeflag: tar.TypeSymlink}
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.link == "" {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// confinementShapes are archives whose links resolve inside the destination
// when read one entry at a time, but which name a path outside it once the
// links they create are followed.
var confinementShapes = map[string][]tarEntry{
	"a symlinked path component": {
		{name: "a", link: "."},
		{name: "a/l", link: ".."},
		{name: "l/outside.txt", body: "written"},
	},
	"a symlinked path component, then a new directory": {
		{name: "a", link: "."},
		{name: "a/l", link: ".."},
		{name: "l/made/outside.txt", body: "written"},
	},
	"a symlink at a file's temporary name": {
		{name: "a", link: "."},
		{name: "a/f.tmp", link: "../outside.txt"},
		{name: "f", body: "written"},
	},
}

// Extraction stays inside its directory however the archive's own links
// resolve: nothing outside it is created or changed (#1367 review).
func TestExtractionIsConfinedToItsDirectory(t *testing.T) {
	extract := map[string]func(t *testing.T, entries []tarEntry, dst string) error{
		"tar.gz": func(t *testing.T, entries []tarEntry, dst string) error {
			_, err := ExtractTarGz(writeTarGz(t, entries), dst)
			return err
		},
		"zip": func(t *testing.T, entries []tarEntry, dst string) error {
			var z []zipEntry
			for _, e := range entries {
				if e.link != "" {
					z = append(z, zipEntry{name: e.name, body: e.link, link: true})
				} else {
					z = append(z, zipEntry{name: e.name, body: e.body})
				}
			}
			_, err := ExtractZip(writeZip(t, z), dst)
			return err
		},
	}
	for format, run := range extract {
		for shape, entries := range confinementShapes {
			t.Run(format+"/"+shape, func(t *testing.T) {
				parent := t.TempDir()
				outside := filepath.Join(parent, "outside.txt")
				if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
					t.Fatal(err)
				}
				dst := filepath.Join(parent, "out")
				err := run(t, entries, dst)
				if b, _ := os.ReadFile(outside); string(b) != "original" {
					t.Fatalf("a file outside the destination changed: %q (err %v)", b, err)
				}
				if names := dirNames(t, parent); len(names) != 1 || names[0] != "outside.txt" {
					t.Fatalf("entries were created outside the destination: %v (err %v)", names, err)
				}
				if err == nil {
					t.Fatalf("the archive was accepted")
				}
			})
		}
	}
}

// Zip archives carry no symbolic links: GoReleaser's Windows zips have none,
// so one is refused rather than interpreted (#1367 review).
func TestExtractZipRefusesSymlinks(t *testing.T) {
	src := writeZip(t, []zipEntry{{name: "bin/real", body: "x"}, {name: "bin/alias", body: "real", link: true}})
	dst := filepath.Join(t.TempDir(), "out")
	if _, err := ExtractZip(src, dst); err == nil {
		t.Fatal("a zip with a symlink was accepted")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Errorf("output left behind")
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// A link must resolve inside the destination once every entry is in place,
// not only when read on its own: two links, the first to "." and the second
// through it to a file beside the destination, are refused, and a plugin
// archive holding them does not install (#1367 review).
func TestExtractedLinksResolveInsideTheDestination(t *testing.T) {
	entries := []tarEntry{
		{name: "a", link: "."},
		{name: "taint-analysis", link: "a/../beside.bin"},
	}
	t.Run("extraction", func(t *testing.T) {
		parent := t.TempDir()
		if err := os.WriteFile(filepath.Join(parent, "beside.bin"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(parent, "out")
		if _, err := ExtractTarGz(writeTarGz(t, entries), dst); err == nil {
			t.Fatal("the archive was accepted")
		}
		if names := dirNames(t, parent); len(names) != 1 || names[0] != "beside.bin" {
			t.Errorf("entries left beside the destination: %v", names)
		}
	})
	t.Run("a link that does not resolve", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out")
		if _, err := ExtractTarGz(writeTarGz(t, []tarEntry{{name: "x", link: "missing"}}), dst); err == nil {
			t.Fatal("a dangling link was accepted")
		}
	})
	t.Run("a link inside still works", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out")
		if _, err := ExtractTarGz(writeTarGz(t, []tarEntry{{name: "bin/real", body: "x"}, {name: "bin/alias", link: "real"}}), dst); err != nil {
			t.Fatalf("ExtractTarGz: %v", err)
		}
	})
	t.Run("a file and its .tmp name", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out")
		if _, err := ExtractTarGz(writeTarGz(t, []tarEntry{{name: "p.tmp", body: "a"}, {name: "p", body: "b"}}), dst); err != nil {
			t.Fatalf("ExtractTarGz: %v", err)
		}
	})
}
