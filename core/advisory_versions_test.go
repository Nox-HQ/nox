package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// One advisory in two versions, as NOX Intelligence answered it on 31 December
// 2026: one request got the copy without a severity (read as medium), the next
// the one with a CVSS vector (nox-hq/nox#1650).
const (
	versionOld = `{"id":"CVE-2099-1650","modified":"2026-12-23T01:00:09.993354616Z","summary":"",
"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`
	versionNew = `{"id":"CVE-2099-1650","modified":"2026-12-26T04:00:07.583873043Z","summary":"heap overflow",
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H"}],
"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`
	// stampNew is versionNew's modified as a batch answer writes it: OSV.dev
	// truncates it to microseconds there.
	stampNew = "2026-12-26T04:00:07.583873Z"
)

// versions answers each batch query with the next of batch (the whole record,
// as the service carries it, or id and stamp alone, as OSV.dev does) and each
// detail request with the next of detail. The last of each repeats.
func versions(t *testing.T, batch, detail []string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	next := func(list *[]string) string {
		mu.Lock()
		defer mu.Unlock()
		s := (*list)[0]
		if len(*list) > 1 {
			*list = (*list)[1:]
		}
		return s
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			if d := next(&detail); d != "" {
				_, _ = w.Write([]byte(d))
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		_, _ = w.Write([]byte(`{"results":[{"vulns":[` + next(&batch) + `]}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func stamped(t *testing.T, stamp string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"id": "CVE-2099-1650", "modified": stamp})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func advisoryScan(t *testing.T, dir string) (severity, fingerprint, message string) {
	t.Helper()
	res, err := RunScanWithOptions(dir, ScanOptions{})
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	for _, f := range res.Findings.Findings() {
		if f.RuleID == "VULN-001" {
			return string(f.Severity), f.Fingerprint, f.Message
		}
	}
	t.Fatal("no dependency finding")
	return "", "", ""
}

// The newest version any source answered with counts, whichever the service
// hands out on this request.
func TestScan_OneAdvisoryIsRatedTheSameOnEveryRun(t *testing.T) {
	intel := versions(t, []string{versionOld, versionNew, versionOld, versionNew, versionOld, versionOld}, []string{versionNew})
	ref := versions(t, []string{stamped(t, stampNew)}, []string{versionNew})
	t.Setenv(IntelligenceEndpointEnv, intel.URL)
	t.Setenv(OSVBaseURLEnv, ref.URL)
	dir := lockfileProject(t, "scan:\n  osv:\n    cache_dir: "+t.TempDir()+"\n")

	var first string
	for run := range 6 {
		severity, fingerprint, message := advisoryScan(t, dir)
		if severity != "high" {
			t.Errorf("run %d: severity %s, want high: %s", run, severity, message)
		}
		if first == "" {
			first = fingerprint
		} else if fingerprint != first {
			t.Errorf("run %d: fingerprint moved: %s", run, message)
		}
	}
}

// The detail endpoint can lag the batch answer. What it served then must not be
// kept as the version the batch announced: the advisory would stay at its old
// content until it changed again.
func TestScan_AnOlderDetailIsNotCachedAsTheNewVersion(t *testing.T) {
	ref := versions(t, []string{stamped(t, stampNew)}, []string{versionOld, versionNew})
	dir := lockfileProject(t, "scan:\n  intelligence:\n    disabled: true\n  osv:\n    base_url: "+ref.URL+"\n    cache_dir: "+t.TempDir()+"\n")

	if severity, _, _ := advisoryScan(t, dir); severity != "medium" {
		t.Fatalf("first scan: severity %s, the endpoint served the old version", severity)
	}
	if severity, _, message := advisoryScan(t, dir); severity != "high" {
		t.Errorf("second scan: severity %s, the old version was cached as the new one: %s", severity, message)
	}
}

// The reference's version replaces the service's only when it is newer and was
// read: not when the service holds the newer one, and not when the reference
// announced a newer one and could not be asked what it says.
func TestScan_ReferenceReplacesOnlyWhatItHasNewer(t *testing.T) {
	for name, c := range map[string]struct {
		intel, refStamp, refDetail, want string
	}{
		"service newer":        {versionNew, "2026-12-23T01:00:09.993354Z", versionOld, "high"},
		"reference unreadable": {versionNew, "2027-01-01T00:00:00Z", "", "high"},
		"old and unreadable":   {versionOld, stampNew, "", "medium"},
	} {
		t.Run(name, func(t *testing.T) {
			intel := versions(t, []string{c.intel}, []string{c.intel})
			ref := versions(t, []string{stamped(t, c.refStamp)}, []string{c.refDetail})
			t.Setenv(IntelligenceEndpointEnv, intel.URL)
			t.Setenv(OSVBaseURLEnv, ref.URL)
			dir := lockfileProject(t, "scan:\n  osv:\n    cache_disabled: true\n")
			severity, _, message := advisoryScan(t, dir)
			if severity != c.want {
				t.Errorf("severity %s, want %s: %s", severity, c.want, message)
			}
		})
	}
}

// One version written to the microsecond and to the nanosecond is one version:
// read as two, its record would never be served from the cache.
func TestOlderVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"2026-12-26T04:00:07.583873Z", "2026-12-26T04:00:07.583873043Z", false},
		{"2026-12-23T01:00:09.993354616Z", stampNew, true},
		{stampNew, "2026-12-23T01:00:09.993354616Z", false},
		{"", stampNew, false},
		{stampNew, "", false},
	} {
		if got := olderVersion(c.a, c.b); got != c.want {
			t.Errorf("olderVersion(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
