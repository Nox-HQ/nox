package oci

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// zipMagic is the signature a zip archive starts with: a local file header,
// or the end-of-central-directory record of an empty archive.
var zipMagic = [][]byte{{'P', 'K', 3, 4}, {'P', 'K', 5, 6}}

// driveLetter is a Windows volume at the start of an entry name (C:/x, C:x).
var driveLetter = regexp.MustCompile(`^[A-Za-z]:`)

// maxZipLinkTarget bounds the body of a symlink entry, which is its target.
const maxZipLinkTarget = 4096

// ExtractZip extracts a zip archive to dstDir, the way ExtractTarGz extracts a
// tar.gz: into a temporary directory renamed into place, with the same entry
// validation (no absolute or drive paths, no parent references, symlinks
// confined to the destination) and the same caps on uncompressed bytes and
// entries. GoReleaser packages every Windows build of a nox plugin as a .zip,
// which was stored as if it were the program (#1333).
func ExtractZip(srcPath, dstDir string) ([]string, error) {
	return extractZip(srcPath, dstDir, defaultMaxExtractSize, defaultMaxExtractEntries)
}

// extractZip is the bounded implementation of ExtractZip.
func extractZip(srcPath, dstDir string, maxBytes int64, maxEntries int) ([]string, error) {
	zr, err := zip.OpenReader(srcPath)
	if err != nil {
		return nil, fmt.Errorf("opening zip: %w", err)
	}
	defer func() { _ = zr.Close() }()
	if len(zr.File) > maxEntries {
		return nil, fmt.Errorf("%w: archive has more than %d entries", ErrSizeExceeded, maxEntries)
	}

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

	var extracted []string
	remaining := maxBytes
	for _, zf := range zr.File {
		if err := validateZipName(zf.Name, tmpDir); err != nil {
			return nil, err
		}
		target := filepath.Join(tmpDir, filepath.Clean(filepath.FromSlash(zf.Name)))
		mode := zf.Mode()
		switch {
		case mode.IsDir() || strings.HasSuffix(zf.Name, "/"):
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, fmt.Errorf("creating directory %s: %w", zf.Name, err)
			}
		case mode&os.ModeSymlink != 0:
			link, err := zipLinkTarget(zf)
			if err != nil {
				return nil, err
			}
			if err := confinedLink(tmpDir, target, link, zf.Name); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, fmt.Errorf("creating parent for %s: %w", zf.Name, err)
			}
			if err := os.Symlink(link, target); err != nil {
				return nil, fmt.Errorf("creating symlink %s: %w", zf.Name, err)
			}
			extracted = append(extracted, filepath.Clean(filepath.FromSlash(zf.Name)))
		case mode.IsRegular():
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, fmt.Errorf("creating parent for %s: %w", zf.Name, err)
			}
			rc, err := zf.Open()
			if err != nil {
				return nil, fmt.Errorf("opening %s: %w", zf.Name, err)
			}
			n, err := extractFile(target, rc, mode, remaining)
			_ = rc.Close()
			if err != nil {
				return nil, fmt.Errorf("extracting %s: %w", zf.Name, err)
			}
			if n > remaining {
				return nil, fmt.Errorf("%w: uncompressed size exceeds %d bytes", ErrSizeExceeded, maxBytes)
			}
			remaining -= n
			extracted = append(extracted, filepath.Clean(filepath.FromSlash(zf.Name)))
		}
	}

	_ = os.RemoveAll(dstDir)
	if err := os.Rename(tmpDir, dstDir); err != nil {
		return nil, fmt.Errorf("renaming extracted dir: %w", err)
	}
	cleanup = false
	return extracted, nil
}

// validateZipName applies the tar rules to a zip entry name, and refuses the
// two forms that name a path elsewhere only on Windows: a backslash, which
// Windows reads as a separator, and a drive letter.
func validateZipName(name, dstDir string) error {
	if strings.Contains(name, `\`) || driveLetter.MatchString(name) {
		return fmt.Errorf("%w: %q is not a portable relative path", ErrPathTraversal, name)
	}
	return validateEntryName(name, dstDir)
}

// zipLinkTarget reads a symlink entry's target, bounded.
func zipLinkTarget(zf *zip.File) (string, error) {
	rc, err := zf.Open()
	if err != nil {
		return "", fmt.Errorf("opening %s: %w", zf.Name, err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxZipLinkTarget+1))
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", zf.Name, err)
	}
	if len(b) > maxZipLinkTarget {
		return "", fmt.Errorf("%w: symlink %s has an oversized target", ErrPathTraversal, zf.Name)
	}
	return string(b), nil
}
