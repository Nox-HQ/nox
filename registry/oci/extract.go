package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ArtifactFormat identifies the packaging format of an artifact blob.
type ArtifactFormat int

const (
	// FormatRawBinary is a single executable binary.
	FormatRawBinary ArtifactFormat = iota
	// FormatTarGz is a gzip-compressed tar archive.
	FormatTarGz
	// FormatZip is a zip archive: GoReleaser's Windows packaging (#1333).
	FormatZip
)

// ErrPathTraversal indicates a tar entry attempted to escape the destination directory.
var ErrPathTraversal = errors.New("tar entry contains path traversal")

const (
	// defaultMaxExtractSize caps the total uncompressed bytes written across all
	// entries during extraction. download() bounds the compressed blob at 500 MB,
	// but gzip's ~1000x worst-case ratio means an archive within that limit could
	// still expand to hundreds of GB and exhaust disk (a decompression bomb).
	// 2 GB comfortably fits any legitimate plugin (binaries + libraries + assets)
	// while capping the worst case to a bounded, recoverable amount of disk.
	defaultMaxExtractSize int64 = 2 * 1024 * 1024 * 1024 // 2 GB

	// defaultMaxExtractEntries caps the number of tar entries processed. This
	// bounds a "many tiny files" bomb, where per-entry filesystem overhead
	// (inodes, directory writes) dominates over the raw byte budget. A real
	// plugin has far fewer entries than this.
	defaultMaxExtractEntries = 100000
)

// gzipMagic is the two-byte magic number for gzip files.
var gzipMagic = []byte{0x1f, 0x8b}

// DetectFormat inspects the first bytes of a file to determine its format.
func DetectFormat(path string) (ArtifactFormat, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("opening file for format detection: %w", err)
	}
	defer func() { _ = f.Close() }()

	header := make([]byte, 4)
	n, err := f.Read(header)
	if err != nil {
		return 0, fmt.Errorf("reading file header: %w", err)
	}
	if n >= 2 && header[0] == gzipMagic[0] && header[1] == gzipMagic[1] {
		return FormatTarGz, nil
	}
	for _, m := range zipMagic {
		if n >= len(m) && bytes.Equal(header[:len(m)], m) {
			return FormatZip, nil
		}
	}
	return FormatRawBinary, nil
}

// ExtractTarGz extracts a gzip-compressed tar archive to dstDir using atomic
// extraction (extract to temp dir, then rename). Returns the list of extracted
// file paths relative to dstDir.
//
// Extraction is bounded: the total uncompressed size and the number of entries
// are capped (see defaultMaxExtractSize / defaultMaxExtractEntries) to defend
// against decompression bombs. ErrSizeExceeded is returned when either cap is
// hit, and no partial output is left behind (the temp dir is removed).
func ExtractTarGz(srcPath, dstDir string) ([]string, error) {
	return extractTarGz(srcPath, dstDir, defaultMaxExtractSize, defaultMaxExtractEntries)
}

// extractTarGz is the bounded implementation of ExtractTarGz. maxBytes caps the
// cumulative uncompressed bytes written; maxEntries caps the number of tar
// entries. It is a separate function (rather than reading package constants
// directly) so tests can exercise the limits with small, fast archives.
func extractTarGz(srcPath, dstDir string, maxBytes int64, maxEntries int) ([]string, error) {
	// Extract to a temporary directory next to dstDir, then rename atomically.
	parentDir := filepath.Dir(dstDir)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return nil, fmt.Errorf("creating parent dir: %w", err)
	}

	tmpDir, err := os.MkdirTemp(parentDir, ".extract-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()
	// Every write goes through root, so no link an earlier entry created can
	// take a later one outside tmpDir (#1367 review).
	root, err := os.OpenRoot(tmpDir)
	if err != nil {
		return nil, fmt.Errorf("opening temp dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	f, err := os.Open(srcPath)
	if err != nil {
		return nil, fmt.Errorf("opening archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("creating gzip reader: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	var extracted, links []string

	// remaining is the running uncompressed-byte budget shared across all
	// entries; entryCount enforces the per-archive entry cap.
	remaining := maxBytes
	entryCount := 0

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("reading tar entry: %w", err)
		}

		entryCount++
		if entryCount > maxEntries {
			return nil, fmt.Errorf("%w: archive has more than %d entries", ErrSizeExceeded, maxEntries)
		}

		if err := validateTarEntry(hdr, tmpDir); err != nil {
			return nil, err
		}

		rel := filepath.Clean(hdr.Name)
		target := filepath.Join(tmpDir, rel)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(rel, os.FileMode(hdr.Mode)&0o777|0o755); err != nil {
				return nil, fmt.Errorf("creating directory %s: %w", hdr.Name, err)
			}

		case tar.TypeReg:
			if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
				return nil, fmt.Errorf("creating parent for %s: %w", hdr.Name, err)
			}
			// Bound this entry to the remaining budget. extractFile reads at most
			// remaining+1 bytes so we can distinguish "exactly at the limit"
			// (allowed) from "over the limit" (rejected) exactly.
			n, err := extractFile(root, rel, tr, hdr.FileInfo().Mode(), remaining)
			if err != nil {
				return nil, fmt.Errorf("extracting %s: %w", hdr.Name, err)
			}
			if n > remaining {
				return nil, fmt.Errorf("%w: uncompressed size exceeds %d bytes", ErrSizeExceeded, maxBytes)
			}
			remaining -= n
			extracted = append(extracted, filepath.Clean(hdr.Name))

		case tar.TypeSymlink:
			if err := confinedLink(tmpDir, target, hdr.Linkname, hdr.Name); err != nil {
				return nil, err
			}
			if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
				return nil, fmt.Errorf("creating parent for %s: %w", hdr.Name, err)
			}
			if err := root.Symlink(hdr.Linkname, rel); err != nil {
				return nil, fmt.Errorf("creating symlink %s: %w", hdr.Name, err)
			}
			links = append(links, rel)
			extracted = append(extracted, filepath.Clean(hdr.Name))
		}
	}

	// Every link must resolve to something inside the root once all entries
	// are in place: read on its own, a link through another link can look
	// confined and is not (#1367 review). One that resolves nowhere is
	// refused too.
	for _, l := range links {
		if _, err := root.Stat(l); err != nil {
			return nil, fmt.Errorf("%w: symlink %s does not resolve inside the destination: %v", ErrPathTraversal, l, err)
		}
	}

	// Atomic rename: remove destination if it exists, then rename temp.
	_ = root.Close()
	_ = os.RemoveAll(dstDir)
	if err := os.Rename(tmpDir, dstDir); err != nil {
		return nil, fmt.Errorf("renaming extracted dir: %w", err)
	}
	cleanup = false

	return extracted, nil
}

// SetExecutable adds executable permission bits to a file.
func SetExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	return os.Chmod(path, info.Mode()|0o111)
}

// validateTarEntry checks that a tar header does not contain path traversal.
func validateTarEntry(hdr *tar.Header, dstDir string) error {
	return validateEntryName(hdr.Name, dstDir)
}

// validateEntryName checks that an archive entry name stays inside dstDir:
// not absolute, no parent reference, and resolving under dstDir.
func validateEntryName(name, dstDir string) error {
	clean := filepath.Clean(name)

	// Reject absolute paths (check both OS-native and Unix-style for cross-platform safety).
	if filepath.IsAbs(clean) || strings.HasPrefix(name, "/") {
		return fmt.Errorf("%w: absolute path %q", ErrPathTraversal, name)
	}

	// Reject entries that start with ".." or contain "..".
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: %q escapes destination", ErrPathTraversal, name)
	}

	// Double-check the resolved path is within dstDir.
	resolved := filepath.Join(dstDir, clean)
	rel, err := filepath.Rel(dstDir, resolved)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: %q resolves outside destination", ErrPathTraversal, name)
	}

	return nil
}

// confinedLink checks that a symlink at target pointing at link stays inside
// root.
func confinedLink(root, target, link, name string) error {
	resolved := link
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(filepath.Dir(target), resolved)
	}
	rel, err := filepath.Rel(root, filepath.Clean(resolved))
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: symlink %s -> %s escapes destination", ErrPathTraversal, name, link)
	}
	return nil
}

// extractFile writes an archive entry to rel under root, reading at most
// limit+1 bytes from r, and returns the number of bytes written. Reading one
// byte past the limit lets the caller detect an over-budget entry exactly
// (n > limit) while an entry sized exactly at the limit still succeeds.
// Because at most limit+1 bytes are ever written before the caller aborts and
// removes the temp dir, a decompression bomb cannot write unbounded output.
//
// The entry is written to a new, randomly suffixed temporary name (O_EXCL:
// never an existing file or link) and renamed into place, all through root, so nothing an
// earlier entry created can redirect the write (#1367 review).
func extractFile(root *os.Root, rel string, r io.Reader, mode os.FileMode, limit int64) (int64, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return 0, err
	}
	// A random suffix, so a regular entry p.tmp next to p does not collide.
	tmp := rel + ".nox-extract-" + hex.EncodeToString(suffix[:])
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode&0o777|0o644)
	if err != nil {
		return 0, err
	}

	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return n, err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmp)
		return n, err
	}

	return n, root.Rename(tmp, rel)
}
