package releasecheck

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// source answers as the public release source does and notes what was asked.
type source struct {
	latest, advisories string // bodies; "" answers 500
	asked              []*http.Request
}

func (s *source) RoundTrip(r *http.Request) (*http.Response, error) {
	s.asked = append(s.asked, r)
	body := s.latest
	if strings.Contains(r.URL.Path, "security-advisories") {
		body = s.advisories
	}
	status := http.StatusOK
	if body == "" {
		status = http.StatusInternalServerError
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

const release = `{"tag_name":"v0.62.0"}`

func advisory(patched string) string {
	return `[{"state":"published","summary":"<script>","vulnerabilities":[{"patched_versions":"` + patched + `"}]}]`
}

func TestCheck_SaysWhatIsNewer(t *testing.T) {
	for name, tc := range map[string]struct {
		current, latest, advisories string
		want                        Result
	}{
		"newer":                 {"0.61.0", release, "[]", Result{Status: Available, Current: "0.61.0", Latest: "0.62.0"}},
		"with a security fix":   {"v0.61.0", release, advisory("0.61.1"), Result{Status: Available, Current: "0.61.0", Latest: "0.62.0", SecurityFix: true}},
		"a range as patched":    {"0.61.0", release, advisory(">= 0.62.0"), Result{Status: Available, Current: "0.61.0", Latest: "0.62.0", SecurityFix: true}},
		"a fix you have":        {"0.61.0", release, advisory("0.61.0"), Result{Status: Available, Current: "0.61.0", Latest: "0.62.0"}},
		"a fix not released":    {"0.61.0", release, advisory("0.63.0"), Result{Status: Available, Current: "0.61.0", Latest: "0.62.0"}},
		"advisories unreadable": {"0.61.0", release, "nonsense", Result{Status: Available, Current: "0.61.0", Latest: "0.62.0"}},
		"up to date":            {"0.62.0", release, "[]", Result{Status: UpToDate, Current: "0.62.0", Latest: "0.62.0"}},
		"ahead":                 {"0.100.0", release, "[]", Result{Status: UpToDate, Current: "0.100.0", Latest: "0.62.0"}},
		"no answer":             {"0.61.0", "", "[]", Result{Status: NotChecked}},
		"not json":              {"0.61.0", "<html>", "[]", Result{Status: NotChecked}},
		"not a version":         {"0.61.0", `{"tag_name":"v1.0.0; rm -rf /"}`, "[]", Result{Status: NotChecked}},
		"a prerelease":          {"0.61.0", `{"tag_name":"v1.0.0","prerelease":true}`, "[]", Result{Status: NotChecked}},
		"too large":             {"0.61.0", `{"tag_name":"v0.62.0","x":"` + strings.Repeat("a", maxReply) + `"}`, "[]", Result{Status: NotChecked}},
	} {
		t.Run(name, func(t *testing.T) {
			s := &source{latest: tc.latest, advisories: tc.advisories}
			if got := Check(context.Background(), t.TempDir(), tc.current, s); got != tc.want {
				t.Errorf("%+v, want %+v", got, tc.want)
			}
		})
	}
}

// A development build or a prerelease is not compared, so nothing is asked.
func TestCheck_AsksNothingForABuildItCannotCompare(t *testing.T) {
	for _, current := range []string{"", "dev+0123456789ab", "0.61.0-rc1", "v0.61.1-0.20270101-abcdef+dirty", "0.1.0-dev"} {
		s := &source{latest: release, advisories: "[]"}
		if got := Check(context.Background(), t.TempDir(), current, s); got.Status != NotChecked || len(s.asked) != 0 {
			t.Errorf("%q: %+v after %d requests", current, got, len(s.asked))
		}
	}
}

// Once a day, whatever came of it; and nothing about the user goes along.
func TestCheck_AsksAtMostOnceADayAndSendsNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nox")
	down := &source{}
	Check(context.Background(), dir, "0.61.0", down)
	up := &source{latest: release, advisories: "[]"}
	if got := Check(context.Background(), dir, "0.61.0", up); got.Status != NotChecked || len(up.asked) != 0 {
		t.Errorf("asked again the same day: %+v, %d", got, len(up.asked))
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.WriteFile(filepath.Join(dir, cacheName), []byte(`{"attempted_at":"`+old.UTC().Format(time.RFC3339)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	first := Check(context.Background(), dir, "0.61.0", up)
	again := Check(context.Background(), dir, "0.61.0", up)
	if first != again || first.Latest != "0.62.0" || len(up.asked) != 2 {
		t.Errorf("%+v then %+v after %d requests", first, again, len(up.asked))
	}
	for _, r := range up.asked {
		if r.Method != http.MethodGet || (r.Body != nil && r.Body != http.NoBody) || r.URL.Host != "api.github.com" || !strings.HasPrefix(r.URL.Path, "/repos/Nox-HQ/nox/") ||
			r.Header.Get("User-Agent") != "release-check" || r.Header.Get("Authorization") != "" || len(r.Header) != 2 || strings.Contains(r.URL.String(), "0.61.0") {
			t.Errorf("%s %s %v", r.Method, r.URL, r.Header)
		}
	}
}
