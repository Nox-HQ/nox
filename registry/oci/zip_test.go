package oci

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nox-hq/nox/registry"
	"github.com/nox-hq/nox/registry/trust"
)

// zipEntry is one entry of a test archive; link marks a symbolic link whose
// body is its target.
type zipEntry struct {
	name, body string
	link       bool
}

func buildZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		switch {
		case e.link:
			h.SetMode(os.ModeSymlink | 0o777)
		case strings.HasSuffix(e.name, "/"):
			h.SetMode(os.ModeDir | 0o755)
		default:
			h.SetMode(0o644)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("zip header %s: %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("zip body %s: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeZip(t *testing.T, entries []zipEntry) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(p, buildZip(t, entries), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The registry publishes every Windows plugin as a GoReleaser .zip (#1333):
// it is detected and extracted, not stored as the program.
func TestDetectFormatZip(t *testing.T) {
	p := writeZip(t, []zipEntry{{name: "a.exe", body: "MZ"}})
	if f, err := DetectFormat(p); err != nil || f != FormatZip {
		t.Fatalf("DetectFormat = %v, %v; want FormatZip", f, err)
	}
}

func TestExtractZip(t *testing.T) {
	src := writeZip(t, []zipEntry{
		{name: "LICENSE", body: "license"},
		{name: "docs/", body: ""},
		{name: "docs/README.md", body: "readme"},
		{name: "nox-plugin-taint-analysis.exe", body: "MZbinary"},
	})
	dst := filepath.Join(t.TempDir(), "out")
	files, err := ExtractZip(src, dst)
	if err != nil {
		t.Fatalf("ExtractZip: %v", err)
	}
	if len(files) != 3 {
		t.Errorf("extracted %v, want 3 files", files)
	}
	b, err := os.ReadFile(filepath.Join(dst, "nox-plugin-taint-analysis.exe"))
	if err != nil || string(b) != "MZbinary" {
		t.Errorf("binary = %q, %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "docs", "README.md")); string(b) != "readme" {
		t.Errorf("nested file = %q", b)
	}
}

// The same entry validation as tar: nothing is written outside the
// destination, and a rejected archive leaves no output behind.
func TestExtractZipRejectsEscapes(t *testing.T) {
	cases := map[string][]zipEntry{
		"parent":           {{name: "../evil", body: "x"}},
		"nested parent":    {{name: "a/../../evil", body: "x"}},
		"absolute":         {{name: "/etc/evil", body: "x"}},
		"backslash parent": {{name: `a\..\..\evil`, body: "x"}},
		"drive letter":     {{name: "C:/Windows/evil", body: "x"}},
		"symlink out":      {{name: "l", body: "../../etc/passwd", link: true}},
		"absolute symlink": {{name: "l", body: "/etc/passwd", link: true}},
		"oversized link":   {{name: "l", body: strings.Repeat("a/", 2100), link: true}},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "out")
			if _, err := ExtractZip(writeZip(t, entries), dst); !errors.Is(err, ErrPathTraversal) {
				t.Fatalf("err = %v, want ErrPathTraversal", err)
			}
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Errorf("output left behind: %v", err)
			}
		})
	}
}

// Bounded like tar: the uncompressed bytes across entries and the number of
// entries are capped, and a capped archive leaves nothing behind.
func TestExtractZipCaps(t *testing.T) {
	big := strings.Repeat("A", 1000)
	t.Run("bytes across entries", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out")
		src := writeZip(t, []zipEntry{{name: "a", body: big}, {name: "b", body: big}})
		if _, err := extractZip(src, dst, 1500, 100); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("err = %v, want ErrSizeExceeded", err)
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Errorf("output left behind")
		}
	})
	t.Run("exactly at the limit", func(t *testing.T) {
		src := writeZip(t, []zipEntry{{name: "a", body: big}, {name: "b", body: big}})
		if _, err := extractZip(src, filepath.Join(t.TempDir(), "out"), 2000, 100); err != nil {
			t.Fatalf("err = %v, want none", err)
		}
	})
	t.Run("entries", func(t *testing.T) {
		src := writeZip(t, []zipEntry{{name: "a", body: "1"}, {name: "b", body: "2"}, {name: "c", body: "3"}})
		if _, err := extractZip(src, filepath.Join(t.TempDir(), "out"), 1<<20, 2); !errors.Is(err, ErrSizeExceeded) {
			t.Fatalf("err = %v, want ErrSizeExceeded", err)
		}
	})
}

// End to end: a Windows install from the registry's .zip records the .exe it
// holds as the binary (#1333).
func TestStoreFetchWindowsZip(t *testing.T) {
	defer func(old string) { goos = old }(goos)
	goos = "windows"
	data := buildZip(t, []zipEntry{
		{name: "LICENSE", body: "l"},
		{name: "README.md", body: "r"},
		{name: "plugin.yaml", body: "p"},
		{name: "nox-plugin-taint-analysis.exe", body: "MZ"},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	defer srv.Close()
	store := NewStore(WithCacheDir(t.TempDir()), WithHTTPClient(srv.Client()), WithVerifier(permissiveVerifier()))
	ve := registry.VersionEntry{Version: "0.7.3", APIVersion: "v1", Artifacts: []registry.PlatformArtifact{{
		OS: "windows", Arch: "amd64", URL: srv.URL + "/nox-plugin-taint-analysis_0.7.3_windows_amd64.zip",
		Size: int64(len(data)), Digest: sha256Digest(data),
	}}}
	got, err := store.FetchFor(context.Background(), "nox/taint-analysis", &ve, "windows", "amd64")
	if err != nil {
		t.Fatalf("FetchFor: %v", err)
	}
	if got.Format != FormatZip || got.ExtractDir == "" {
		t.Fatalf("Format = %d, ExtractDir = %q; want an extracted zip", got.Format, got.ExtractDir)
	}
	if filepath.Base(got.BinaryPath) != "nox-plugin-taint-analysis.exe" {
		t.Errorf("BinaryPath = %q", got.BinaryPath)
	}
	if _, err := os.Stat(got.BinaryPath); err != nil {
		t.Errorf("BinaryPath does not exist: %v", err)
	}
}

// An archive with no program is an install error, not a BinaryPath that
// names whatever sits at the plugin's short name (#1367 review).
func TestStoreFetchArchiveWithoutAProgram(t *testing.T) {
	data := buildTarGz(t, map[string]string{"README.md": "r"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	defer srv.Close()
	store := NewStore(WithCacheDir(t.TempDir()), WithHTTPClient(srv.Client()), WithVerifier(trust.NewVerifier()))
	ve := registry.VersionEntry{Version: "1.0.0", APIVersion: "v1", Artifacts: []registry.PlatformArtifact{{
		OS: "linux", Arch: "amd64", URL: srv.URL + "/p.tar.gz", Size: int64(len(data)), Digest: sha256Digest(data),
	}}}
	if got, err := store.FetchFor(context.Background(), "nox/taint-analysis", &ve, "linux", "amd64"); err == nil {
		t.Fatalf("installed with BinaryPath %q", got.BinaryPath)
	}
}
