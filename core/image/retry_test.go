package image

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// flaky answers from the registry, after the failures it holds for a path.
type flaky struct {
	reg    *registry
	path   string // the requests that fail contain it
	fail   []failure
	always bool // the last failure is repeated
	asked  int
}

type failure struct {
	status int
	after  string // Retry-After
	err    error
	cut    bool // the connection breaks within the content
}

func (f *flaky) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	f.reg.serve(rec, req)
	resp := rec.Result()
	resp.Request = req
	if !strings.Contains(req.URL.Path, f.path) || resp.StatusCode == http.StatusUnauthorized {
		return resp, nil
	}
	f.asked++
	if len(f.fail) == 0 || !f.always && f.asked > len(f.fail) {
		return resp, nil
	}
	x := f.fail[min(f.asked, len(f.fail))-1]
	switch {
	case x.err != nil:
		return nil, x.err
	case x.cut:
		b, _ := io.ReadAll(resp.Body)
		resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(string(b[:len(b)/2])), cutReader{}))
		return resp, nil
	}
	resp.StatusCode = x.status
	resp.Header.Set("Retry-After", x.after)
	return resp, nil
}

type cutReader struct{}

func (cutReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type handshakeTimeout struct{}

func (handshakeTimeout) Error() string   { return "net/http: TLS handshake timeout" }
func (handshakeTimeout) Timeout() bool   { return true }
func (handshakeTimeout) Temporary() bool { return true }

var _ net.Error = handshakeTimeout{}

// A digest may come without its algorithm in front.
func TestABareDigestIsVerified(t *testing.T) {
	reg := newRegistry(t)
	body := layer(t, file{name: "etc/os-release", body: alpineRelease})
	digest := reg.addBlob(body)
	c := &Client{CacheDir: t.TempDir(), registryOverride: reg.srv.URL}
	rc, err := c.fetch(t.Context(), ParseRef("golang"), "blobs", strings.TrimPrefix(digest, "sha256:"))
	if err == nil {
		_ = rc.Close()
	}
	// The registry knows the full form only; the answer must not be a mismatch.
	if err != nil && strings.Contains(err.Error(), "does not match") {
		t.Error(err)
	}
}

// #1568: one short failure must not leave the image unread, and one that stays
// must not read as an image without packages.
func TestAShortFailureIsAskedAgain(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for name, tc := range map[string]struct {
		path     string
		fail     []failure
		always   bool
		tamper   bool
		deadline time.Duration
		asked    int
		took     time.Duration
		err      string // "" when the image is read
	}{
		"nothing fails":            {path: "/blobs/", asked: 1},
		"TLS handshake timeout":    {path: "/manifests/", fail: []failure{{err: handshakeTimeout{}}}, asked: 3, took: time.Second},
		"500":                      {path: "/blobs/", fail: []failure{{status: 500}}, asked: 2, took: time.Second},
		"503 twice":                {path: "/blobs/", fail: []failure{{status: 503}, {status: 503}}, asked: 3, took: 4 * time.Second},
		"429 with Retry-After":     {path: "/blobs/", fail: []failure{{status: 429, after: "20"}}, asked: 2, took: 20 * time.Second},
		"cut within the content":   {path: "/blobs/", fail: []failure{{cut: true}}, asked: 2, took: time.Second},
		"the token service":        {path: "/token", fail: []failure{{status: 502}}, asked: 2, took: time.Second},
		"fails always":             {path: "/blobs/", fail: []failure{{status: 503}}, always: true, asked: 3, took: 4 * time.Second, err: "503 Service Unavailable (3 attempts)"},
		"waits longer than it may": {path: "/blobs/", fail: []failure{{status: 429, after: "3600"}}, always: true, asked: 1, err: "429 Too Many Requests"},
		"no time left":             {path: "/blobs/", fail: []failure{{status: 503}}, always: true, deadline: 2 * time.Second, asked: 2, took: time.Second, err: "503 Service Unavailable (2 attempts)"},

		"404":                       {path: "/blobs/", fail: []failure{{status: 404}}, always: true, asked: 1, err: "404 Not Found"},
		"403":                       {path: "/blobs/", fail: []failure{{status: 403}}, always: true, asked: 1, err: "403 Forbidden"},
		"refused":                   {path: "/blobs/", fail: []failure{{err: refused}}, always: true, asked: 1, err: "connection refused"},
		"wrong content":             {path: "/blobs/", tamper: true, asked: 1, err: "content does not match its digest"},
		"wrong content after a 503": {path: "/blobs/", fail: []failure{{status: 503}}, tamper: true, asked: 2, took: time.Second, err: "content does not match its digest"},
	} {
		t.Run(name, func(t *testing.T) {
			reg := &registry{blobs: map[string][]byte{}, manifests: map[string][]byte{}, types: map[string]string{}, srv: &httptest.Server{URL: "http://registry.test"}}
			body := layer(t, file{name: "etc/os-release", body: alpineRelease}, file{name: "lib/apk/db/installed", body: apkInstalled})
			digest := reg.image(t, body)
			if tc.tamper {
				reg.tamper = digestOf(body)
			}
			cache := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tc.deadline > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.deadline)
					defer cancel()
				}
				tr := &flaky{reg: reg, path: tc.path, fail: tc.fail, always: tc.always}
				c := &Client{HTTP: &http.Client{Transport: tr}, CacheDir: cache, registryOverride: "http://registry.test"}
				start := time.Now()
				got, err := c.Contents(ctx, "golang", digest)
				if took := time.Since(start); took != tc.took {
					t.Errorf("took %v, want %v", took, tc.took)
				}
				if tr.asked != tc.asked {
					t.Errorf("asked %d times, want %d", tr.asked, tc.asked)
				}
				if tc.err == "" && (err != nil || len(got.Packages) == 0) {
					t.Errorf("not read: %v, %d packages", err, len(got.Packages))
				}
				if tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
					t.Errorf("error %v, want %q", err, tc.err)
				}
			})
			if left, _ := filepath.Glob(filepath.Join(cache, "blobs", "sha256", "partial-*")); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
			if _, err := os.Stat(filepath.Join(cache, "blobs", "sha256", strings.TrimPrefix(digestOf(body), "sha256:"))); (err == nil) != (tc.err == "") {
				t.Errorf("the layer in the cache: %v", err)
			}
		})
	}
}
