package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// serveFailingIndex always answers 503, the way the local test registry from
// #1470 did.
func serveFailingIndex(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// clientWithOneBrokenSource returns a client over a registry that answers and
// one that always 503s, the setup #1470 was reported with.
func clientWithOneBrokenSource(t *testing.T) *Client {
	t.Helper()
	working := serveIndex(t, testIndex())
	t.Cleanup(working.Close)
	broken := serveFailingIndex(t)

	c := NewClient(WithCacheDir(t.TempDir()), WithCacheTTL(0)) // every cache is stale
	_ = c.AddSource(Source{Name: "official", URL: working.URL})
	_ = c.AddSource(Source{Name: "local", URL: broken.URL})
	return c
}

// A registry that could not be read is named with its error even though the
// other one answered, and what the working one holds is still returned.
func TestSearchNamesTheFailedRegistryWhenAnotherAnswered(t *testing.T) {
	c := clientWithOneBrokenSource(t)

	results, err := c.Search(context.Background(), "dast")
	if err == nil {
		t.Fatal("a failed registry must be reported, not dropped")
	}
	if !IsIncomplete(err) {
		t.Fatalf("err = %v, want an *IncompleteError", err)
	}
	var inc *IncompleteError
	if !errors.As(err, &inc) {
		t.Fatalf("errors.As(*IncompleteError) failed on %v", err)
	}
	if len(inc.Failures) != 1 || inc.Failures[0].Source != "local" {
		t.Fatalf("failures = %+v, want exactly the \"local\" source", inc.Failures)
	}
	if inc.Failures[0].Err == nil {
		t.Error("the failure carries no error of its own")
	}
	if !strings.Contains(err.Error(), "local") || !strings.Contains(err.Error(), "503") {
		t.Errorf("the error should name the source and why it failed, got %q", err)
	}
	if len(results) != 1 || results[0].Name != "nox/dast" {
		t.Errorf("results from the registry that answered = %+v, want nox/dast", results)
	}
}

// A query that matches nothing while a registry failed is not a plain "not
// found": the error says the answer is incomplete and names the gap.
func TestSearchNotFoundWithAFailedRegistrySaysIncomplete(t *testing.T) {
	c := clientWithOneBrokenSource(t)

	results, err := c.Search(context.Background(), "test/one")
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none", results)
	}
	if !IsIncomplete(err) {
		t.Fatalf("err = %v, want an *IncompleteError", err)
	}
	if !strings.Contains(err.Error(), "incomplete") || !strings.Contains(err.Error(), `source "local"`) {
		t.Errorf("the error should say the answer is incomplete and which source failed, got %q", err)
	}
}

// Resolve still returns the version it found in a registry that answered; the
// gap comes back beside it so the install can go ahead and report it.
func TestResolveFoundInWorkingRegistryWhenAnotherFailed(t *testing.T) {
	c := clientWithOneBrokenSource(t)

	ve, err := c.Resolve(context.Background(), "nox/dast", "1.0.0")
	if ve == nil {
		t.Fatalf("Resolve returned no version; err = %v", err)
	}
	if ve.Version != "1.0.0" {
		t.Errorf("resolved version = %q, want 1.0.0", ve.Version)
	}
	if !IsIncomplete(err) {
		t.Fatalf("err = %v, want an *IncompleteError beside the version", err)
	}
}

// When nothing matches and a registry failed, "no version matches" must not
// stand on its own: the version may be in the registry that could not be read.
func TestResolveNotFoundWithAFailedRegistryCarriesBothReasons(t *testing.T) {
	c := clientWithOneBrokenSource(t)

	ve, err := c.Resolve(context.Background(), "test/one", "*")
	if ve != nil {
		t.Fatalf("Resolve returned %+v, want nothing", ve)
	}
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, `no version of "test/one" matches constraint "*"`) {
		t.Errorf("the error should still say no version matched, got %q", msg)
	}
	if !strings.Contains(msg, "incomplete") || !strings.Contains(msg, `source "local"`) {
		t.Errorf("the error should say the answer is incomplete and name the failed source, got %q", msg)
	}
}

// With every registry healthy there is nothing to report.
func TestAllRegistriesHealthyReportsNothing(t *testing.T) {
	a := serveIndex(t, testIndex())
	t.Cleanup(a.Close)
	b := serveIndex(t, testIndexV2())
	t.Cleanup(b.Close)

	c := NewClient(WithCacheDir(t.TempDir()), WithCacheTTL(0))
	_ = c.AddSource(Source{Name: "official", URL: a.URL})
	_ = c.AddSource(Source{Name: "second", URL: b.URL})

	results, err := c.Search(context.Background(), "dast")
	if err != nil {
		t.Fatalf("Search with healthy registries: %v", err)
	}
	if len(results) == 0 {
		t.Error("no results from two healthy registries")
	}

	ve, err := c.Resolve(context.Background(), "nox/dast", "*")
	if err != nil {
		t.Fatalf("Resolve with healthy registries: %v", err)
	}
	if ve == nil {
		t.Error("no version resolved from two healthy registries")
	}
}

// When no registry answers at all, the failures are the answer: nothing came
// back, so the error is a plain failure rather than an incomplete answer.
func TestAllRegistriesFailingIsNotIncomplete(t *testing.T) {
	c := NewClient(WithCacheDir(t.TempDir()), WithCacheTTL(0))
	_ = c.AddSource(Source{Name: "one", URL: serveFailingIndex(t).URL})
	_ = c.AddSource(Source{Name: "two", URL: serveFailingIndex(t).URL})

	_, err := c.Search(context.Background(), "anything")
	if err == nil {
		t.Fatal("expected an error when no registry answers")
	}
	if IsIncomplete(err) {
		t.Errorf("a total failure must not be reported as an incomplete answer: %v", err)
	}
	if !strings.Contains(err.Error(), "one") || !strings.Contains(err.Error(), "two") {
		t.Errorf("the error should name both failed sources, got %q", err)
	}
}

// The oldest-index timestamp is still readable from the registries that
// answered; the failed one must not blank it out and make the staleness
// warning disappear.
func TestOldestGeneratedAtSurvivesAFailedRegistry(t *testing.T) {
	c := clientWithOneBrokenSource(t)

	at, ok := c.OldestGeneratedAt(context.Background())
	if !ok {
		t.Fatal("OldestGeneratedAt found no timestamp although one registry answered")
	}
	want := time.Date(2026, 2, 8, 0, 0, 0, 0, time.UTC)
	if !at.Equal(want) {
		t.Errorf("OldestGeneratedAt = %v, want %v", at, want)
	}
}

// A version that needs a newer nox is not the whole answer either while a
// registry could not be read: it may have one that fits.
func TestResolveTooNewWithAFailedRegistryCarriesBothReasons(t *testing.T) {
	idx := testIndex()
	for i := range idx.Plugins {
		for j := range idx.Plugins[i].Versions {
			idx.Plugins[i].Versions[j].MinNoxVersion = "9.0.0"
		}
	}
	srv := serveIndex(t, idx)
	t.Cleanup(srv.Close)
	c := NewClient(WithCacheDir(t.TempDir()), WithCacheTTL(0))
	_ = c.AddSource(Source{Name: "official", URL: srv.URL})
	_ = c.AddSource(Source{Name: "local", URL: serveFailingIndex(t).URL})

	_, err := c.Resolve(context.Background(), "nox/dast", "*", WithNoxVersion("1.0.0"))
	if err == nil || !strings.Contains(err.Error(), "requires nox >= 9.0.0") || !strings.Contains(err.Error(), `source "local"`) {
		t.Errorf("err = %v, want the needed nox and the failed source", err)
	}
}
