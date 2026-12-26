package oci

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/nox-hq/nox/registry/internal/httpretry"
)

// ErrSizeExceeded indicates an artifact exceeds the maximum download size.
var ErrSizeExceeded = errors.New("artifact exceeds maximum download size")

// downloadSignature fetches a small signature file (e.g. cosign .sig
// or .crt) into the cache's signatures/ directory. Signatures are
// expected to be << 16 KB so the size budget is much smaller than
// for archives.
func (s *Store) downloadSignature(ctx context.Context, rawURL string) (string, error) {
	finalURL, err := s.rewriteURL(rawURL)
	if err != nil {
		return "", fmt.Errorf("rewriting signature URL: %w", err)
	}
	sigDir := filepath.Join(s.cacheDir, "signatures")
	if err := os.MkdirAll(sigDir, 0o755); err != nil {
		return "", err
	}
	var path string
	err = httpretry.Get(ctx, s.httpClient, finalURL, func(r io.Reader) (err error) {
		// 64 KB cap — Sigstore .sig payloads are tiny.
		path, _, err = saveTemp(sigDir, "sig-*.bin", io.LimitReader(r, 64*1024))
		return err
	})
	if status, ok := errors.AsType[*httpretry.StatusError](err); ok {
		return "", fmt.Errorf("signature URL returned %w", status)
	}
	if err != nil {
		return "", fmt.Errorf("fetching signature: %w", err)
	}
	return path, nil
}

// saveTemp writes r to a new file in dir. Nothing is left behind on an error.
func saveTemp(dir, pattern string, r io.Reader) (path string, written int64, err error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", 0, fmt.Errorf("creating temp file: %w", err)
	}
	written, err = io.Copy(f, r)
	if err != nil {
		err = fmt.Errorf("reading response body: %w", err)
	}
	if closeErr := f.Close(); err == nil && closeErr != nil {
		err = fmt.Errorf("closing temp file: %w", closeErr)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", written, err
	}
	return f.Name(), written, nil
}

// download fetches a URL to a temporary file in the store's tmp directory.
// It enforces the configured maximum download size. On success it returns the
// temporary file path and the number of bytes written. The caller is responsible
// for cleaning up or renaming the temp file.
func (s *Store) download(ctx context.Context, rawURL string, expectedSize int64) (tmpPath string, written int64, err error) {
	finalURL, err := s.rewriteURL(rawURL)
	if err != nil {
		return "", 0, fmt.Errorf("rewriting URL: %w", err)
	}

	tmpDir := filepath.Join(s.cacheDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return "", 0, fmt.Errorf("creating tmp dir: %w", err)
	}

	err = httpretry.Get(ctx, s.httpClient, finalURL, func(r io.Reader) (err error) {
		// Read up to maxSize+1 to detect oversized responses.
		tmpPath, written, err = saveTemp(tmpDir, "download-*", io.LimitReader(r, s.maxSize+1))
		if err == nil && written > s.maxSize {
			_ = os.Remove(tmpPath)
			tmpPath, err = "", ErrSizeExceeded
		}
		return err
	})
	if status, ok := errors.AsType[*httpretry.StatusError](err); ok {
		return "", 0, fmt.Errorf("download returned %w", status)
	}
	if err != nil {
		return "", written, fmt.Errorf("downloading artifact: %w", err)
	}
	return tmpPath, written, nil
}

// rewriteURL replaces the scheme+host of a URL with the configured mirror base.
// If no mirror is configured, the original URL is returned unchanged.
func (s *Store) rewriteURL(original string) (string, error) {
	if s.mirrorBase == "" {
		return original, nil
	}

	origParsed, err := url.Parse(original)
	if err != nil {
		return "", fmt.Errorf("parsing original URL: %w", err)
	}

	mirrorParsed, err := url.Parse(s.mirrorBase)
	if err != nil {
		return "", fmt.Errorf("parsing mirror base: %w", err)
	}

	origParsed.Scheme = mirrorParsed.Scheme
	origParsed.Host = mirrorParsed.Host
	return origParsed.String(), nil
}
