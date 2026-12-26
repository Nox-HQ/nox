package registry

import (
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/nox-hq/nox/registry/internal/httpretry/faketransport"
)

func TestTheIndexIsAskedForAgain(t *testing.T) {
	const index = `{"schema_version":"2","plugins":[{"name":"nox/a"}]}`
	for name, tc := range map[string]struct {
		answers  []faketransport.Answer
		requests int
		err      string
	}{
		"error, then fine": {[]faketransport.Answer{{Status: 503}, {Status: 200, Body: index}}, 2, ""},
		"cut off, then fine": {
			[]faketransport.Answer{{Status: 200, Body: index[:20], Cut: true}, {Status: 200, Body: index}}, 2, "",
		},
		"error to the end": {[]faketransport.Answer{{Status: 503}}, 3, "registry returned HTTP 503 (3 attempts)"},
		"404, asked once":  {[]faketransport.Answer{{Status: 404}}, 1, "registry returned HTTP 404"},
		"not an index":     {[]faketransport.Answer{{Status: 200, Body: "<html>"}}, 1, "parsing index"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tr := &faketransport.Transport{Answers: tc.answers}
				c := NewClient(WithCacheDir(t.TempDir()), WithHTTPClient(&http.Client{Transport: tr}))
				if err := c.AddSource(Source{Name: "official", URL: "https://registry.test/index.json"}); err != nil {
					t.Fatal(err)
				}
				found, err := c.Search(t.Context(), "nox/a")
				if tr.Requests != tc.requests {
					t.Errorf("%d requests, want %d", tr.Requests, tc.requests)
				}
				if tc.err == "" {
					if err != nil || len(found) != 1 {
						t.Fatalf("found %d, error %v", len(found), err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("error %v, want %q", err, tc.err)
				}
				if tc.requests == 1 && strings.Contains(err.Error(), "attempts") {
					t.Errorf("one request, but the message counts attempts: %v", err)
				}
			})
		})
	}
}
