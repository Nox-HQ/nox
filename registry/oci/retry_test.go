package oci

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nox-hq/nox/registry/internal/httpretry/faketransport"
)

func TestTheArchiveAndTheSignatureAreAskedForAgain(t *testing.T) {
	const content = "the whole file"
	fetches := map[string]struct {
		subject string
		fetch   func(*testing.T, *Store) (string, error)
	}{
		"archive": {"download", func(t *testing.T, s *Store) (string, error) {
			path, _, err := s.download(t.Context(), "https://registry.test/a.tar.gz", int64(len(content)))
			return path, err
		}},
		"signature": {"signature URL", func(t *testing.T, s *Store) (string, error) {
			return s.downloadSignature(t.Context(), "https://registry.test/a.sig")
		}},
	}
	for what, f := range fetches {
		for name, tc := range map[string]struct {
			answers  []faketransport.Answer
			requests int
			err      string
		}{
			"error, then fine": {[]faketransport.Answer{{Status: 502}, {Status: 200, Body: content}}, 2, ""},
			"cut off, then fine": {
				[]faketransport.Answer{{Status: 200, Body: "the who", Cut: true}, {Status: 200, Body: content}}, 2, "",
			},
			"error to the end":   {[]faketransport.Answer{{Status: 503}}, 3, f.subject + " returned HTTP 503 (3 attempts)"},
			"cut off to the end": {[]faketransport.Answer{{Status: 200, Body: "the who", Cut: true}}, 3, "(3 attempts)"},
			"404, asked once":    {[]faketransport.Answer{{Status: 404}}, 1, f.subject + " returned HTTP 404"},
		} {
			t.Run(what+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					tr := &faketransport.Transport{Answers: tc.answers}
					dir := t.TempDir()
					path, err := f.fetch(t, NewStore(WithCacheDir(dir), WithHTTPClient(&http.Client{Transport: tr})))
					if tr.Requests != tc.requests {
						t.Errorf("%d requests, want %d", tr.Requests, tc.requests)
					}
					left := 0
					if err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
						if err == nil && !d.IsDir() {
							left++
						}
						return err
					}); err != nil {
						t.Fatal(err)
					}
					if tc.err != "" {
						if err == nil || !strings.Contains(err.Error(), tc.err) {
							t.Errorf("error %v, want %q", err, tc.err)
						}
						if left != 0 {
							t.Errorf("%d files left behind", left)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if got, err := os.ReadFile(path); err != nil || string(got) != content {
						t.Errorf("file holds %q (%v), want %q", got, err, content)
					}
					if left != 1 {
						t.Errorf("%d files, want only the finished one", left)
					}
				})
			})
		}
	}
}

func TestAnArchiveThatIsTooLargeIsNotKeptOrAskedForAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &faketransport.Transport{Answers: []faketransport.Answer{{Status: 200, Body: "too large"}}}
		dir := t.TempDir()
		s := NewStore(WithCacheDir(dir), WithHTTPClient(&http.Client{Transport: tr}), WithMaxDownloadSize(8))
		if _, _, err := s.download(t.Context(), "https://registry.test/a.tar.gz", 9); !errors.Is(err, ErrSizeExceeded) {
			t.Errorf("error %v, want %v", err, ErrSizeExceeded)
		}
		if left, err := os.ReadDir(filepath.Join(dir, "tmp")); err != nil || len(left) != 0 {
			t.Errorf("%d files left behind (%v)", len(left), err)
		}
		if tr.Requests != 1 {
			t.Errorf("%d requests, want 1", tr.Requests)
		}
	})
}
