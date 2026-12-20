package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nox-hq/nox-core/degrade"
	"github.com/nox-hq/nox-core/vulnsource"
	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
)

// fakeIntel is an httptest stand-in for NOX Intelligence's OSV surface. Each
// /v1/querybatch request is handed to batch with its 1-based call number; every
// /v1/vulns/{id} request is counted and answered with a full document.
type fakeIntel struct {
	mu      sync.Mutex
	calls   int
	batches [][]string // package names per querybatch request, in arrival order
	details []string   // ids fetched from /v1/vulns
	batch   func(call int, names []string, w http.ResponseWriter) bool
	// stall, when it says so for a call, holds that querybatch request
	// unanswered until the client gives up on it: an answer that never
	// arrives in time, on any runner (#1342).
	stall func(call int) bool
	// overran counts stalls the client never gave up on: a missing
	// deadline, which would otherwise hang until go test's timeout.
	overran int
}

// stallLimit ends a stall the client should long since have given up on.
const stallLimit = 10 * time.Second

func (f *fakeIntel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v1/querybatch"):
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		names := make([]string, len(req.Queries))
		for i, q := range req.Queries {
			names[i] = q.Package.Name
		}
		f.mu.Lock()
		f.calls++
		call := f.calls
		f.batches = append(f.batches, names)
		f.mu.Unlock()
		if f.stall != nil && f.stall(call) {
			select {
			case <-r.Context().Done():
			case <-time.After(stallLimit):
				f.mu.Lock()
				f.overran++
				f.mu.Unlock()
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		if f.batch != nil && f.batch(call, names, w) {
			return
		}
		writeBatch(w, names, nil, true)
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/v1/vulns/"):
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		f.mu.Lock()
		f.details = append(f.details, id)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(fullDoc(id))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeIntel) snapshot() (calls int, batches [][]string, details []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, append([][]string(nil), f.batches...), append([]string(nil), f.details...)
}

// assertNoOverrun fails a test whose client waited out a stall instead of
// abandoning it at its deadline.
func assertNoOverrun(t *testing.T, f *fakeIntel) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.overran > 0 {
		t.Errorf("the client waited %d stalled answer(s) past %v: no attempt deadline applied", f.overran, stallLimit)
	}
}

// vulnID names the one advisory the fake service reports for a package.
func vulnID(name string) string { return "NOX-TEST-" + name }

func fullDoc(id string) map[string]any {
	return map[string]any{
		"id": id, "modified": "2026-12-01T00:00:00Z", "summary": "s " + id,
		"details":  "d " + id,
		"affected": []map[string]any{{"package": map[string]any{"name": "x", "ecosystem": "Debian:12"}}},
	}
}

// writeBatch answers one advisory per package. status, when set for a name,
// is that result's nox_coverage status; withCoverage adds "complete" to the
// rest, as the service does (an old server sends no coverage at all). Full
// documents are sent unless the status is incomplete, which mirrors #192: a
// package cut by the budget comes back as {id, modified}.
func writeBatch(w http.ResponseWriter, names []string, status map[string]string, withCoverage bool) {
	results := make([]map[string]any, len(names))
	for i, n := range names {
		doc := fullDoc(vulnID(n))
		res := map[string]any{}
		st := status[n]
		if st == "" && withCoverage {
			st = "complete"
		}
		if st == "incomplete" {
			doc = map[string]any{"id": vulnID(n), "modified": "2026-12-01T00:00:00Z"}
			res["nox_coverage"] = map[string]any{"status": st, "reason": "budget reached"}
		} else if st != "" {
			res["nox_coverage"] = map[string]any{"status": st}
		}
		res["vulns"] = []any{doc}
		results[i] = res
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

// testPolicy records sleeps instead of sleeping. Its deadlines cannot fire
// on any runner: a test that counts requests must not see a retry because
// the machine was slow (#1342). A test of the deadline itself uses
// deadlinePolicy and a fake that stalls.
func testPolicy(slept *[]time.Duration, mu *sync.Mutex) lookupPolicy {
	return deadlinePolicy(slept, mu, time.Minute)
}

// stallDeadline bounds an attempt in the tests of the deadline. A stalled
// answer never arrives, so it only has to leave room for a prompt one.
const stallDeadline = 2 * time.Second

// deadlinePolicy is testPolicy with attempts and requests bounded by d.
func deadlinePolicy(slept *[]time.Duration, mu *sync.Mutex, d time.Duration) lookupPolicy {
	p := defaultLookupPolicy()
	p.attemptTimeout = d
	p.requestTimeout = d
	p.totalBudget = time.Minute
	p.jitter = func(d time.Duration) time.Duration { return d }
	p.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		*slept = append(*slept, d)
		mu.Unlock()
		return ctx.Err()
	}
	return p
}

func debianQueries(names ...string) []vulnsource.Query {
	qs := make([]vulnsource.Query, len(names))
	for i, n := range names {
		qs[i] = vulnsource.Query{Ecosystem: "debian:12", Name: n, Version: "1.0"}
	}
	return qs
}

// TestLookupTransport_Retry is the before/after evidence for the DEGRADED
// gate: a first querybatch answer that is too slow, a 503 or a dropped
// connection used to cost the whole lookup; now it is asked again, after 2 s
// and then 5 s, and a later answer is used.
func TestLookupTransport_Retry(t *testing.T) {
	tests := []struct {
		name       string
		fail       func(call int, w http.ResponseWriter) bool
		stall      func(call int) bool
		wantCalls  int
		wantSleeps []time.Duration
		wantFound  bool
		wantDeg    degrade.Kind // "" means no degradation
	}{
		{
			name: "slow first answer, retry answers",
			// The first answer never comes within the attempt deadline.
			stall:     func(call int) bool { return call == 1 },
			fail:      func(int, http.ResponseWriter) bool { return false },
			wantCalls: 2, wantSleeps: []time.Duration{2 * time.Second}, wantFound: true,
		},
		{
			name: "503 twice, third answers",
			fail: func(call int, w http.ResponseWriter) bool {
				if call <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				return false
			},
			wantCalls: 3, wantSleeps: []time.Duration{2 * time.Second, 5 * time.Second}, wantFound: true,
		},
		{
			name: "connection dropped, retry answers",
			fail: func(call int, w http.ResponseWriter) bool {
				if call == 1 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return true
				}
				return false
			},
			wantCalls: 2, wantSleeps: []time.Duration{2 * time.Second}, wantFound: true,
		},
		{
			name: "400 is the answer, not retried",
			fail: func(_ int, w http.ResponseWriter) bool {
				w.WriteHeader(http.StatusBadRequest)
				return true
			},
			wantCalls: 1, wantDeg: degrade.OSV,
		},
		{
			name: "503 every time: three attempts, then the lookup fails as before",
			fail: func(_ int, w http.ResponseWriter) bool {
				w.WriteHeader(http.StatusServiceUnavailable)
				return true
			},
			wantCalls: 3, wantSleeps: []time.Duration{2 * time.Second, 5 * time.Second}, wantDeg: degrade.OSV,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeIntel{stall: tt.stall, batch: func(call int, names []string, w http.ResponseWriter) bool {
				return tt.fail(call, w)
			}}
			srv := httptest.NewServer(f)
			defer srv.Close()

			var slept []time.Duration
			var mu sync.Mutex
			policy := testPolicy(&slept, &mu)
			if tt.stall != nil {
				policy = deadlinePolicy(&slept, &mu, stallDeadline)
			}
			client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, policy)}
			deg := &degrade.Degradations{}
			src := osvsource.NewNamed("nox-intelligence", srv.URL, client, deg)

			out, err := src.Lookup(context.Background(), debianQueries("openssl"))
			if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			assertNoOverrun(t, f)
			calls, _, _ := f.snapshot()
			if calls != tt.wantCalls {
				t.Errorf("querybatch calls = %d, want %d", calls, tt.wantCalls)
			}
			mu.Lock()
			gotSleeps := append([]time.Duration(nil), slept...)
			mu.Unlock()
			if !reflect.DeepEqual(gotSleeps, tt.wantSleeps) {
				t.Errorf("backoffs = %v, want %v", gotSleeps, tt.wantSleeps)
			}
			if found := len(out[0]) == 1; found != tt.wantFound {
				t.Errorf("advisory found = %v, want %v (out=%v)", found, tt.wantFound, out)
			}
			assertDegradation(t, deg, tt.wantDeg)
		})
	}
}

// TestLookupTransport_BeforeAfter runs the same slow-then-fast service through
// the client nox used (one 30 s http.Client timeout, scaled down here) and the
// new one, so the difference is one assertion apart.
func TestLookupTransport_BeforeAfter(t *testing.T) {
	newServer := func() (*fakeIntel, *httptest.Server) {
		f := &fakeIntel{stall: func(call int) bool { return call == 1 }}
		return f, httptest.NewServer(f)
	}

	t.Run("before: one shared timeout, no retry", func(t *testing.T) {
		f, srv := newServer()
		defer srv.Close()
		deg := &degrade.Degradations{}
		src := osvsource.NewNamed("nox-intelligence", srv.URL, &http.Client{Timeout: stallDeadline}, deg)
		out, _ := src.Lookup(context.Background(), debianQueries("openssl"))
		calls, _, _ := f.snapshot()
		if calls != 1 || len(out[0]) != 0 {
			t.Fatalf("calls=%d out=%v; the old client should give up after one slow answer", calls, out)
		}
		assertDegradation(t, deg, degrade.OSV)
	})

	t.Run("after: retried, answered, nothing degraded", func(t *testing.T) {
		f, srv := newServer()
		defer srv.Close()
		var slept []time.Duration
		var mu sync.Mutex
		client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, deadlinePolicy(&slept, &mu, stallDeadline))}
		deg := &degrade.Degradations{}
		src := osvsource.NewNamed("nox-intelligence", srv.URL, client, deg)
		out, err := src.Lookup(context.Background(), debianQueries("openssl"))
		if err != nil {
			t.Fatal(err)
		}
		assertNoOverrun(t, f)
		calls, _, _ := f.snapshot()
		if calls != 2 || len(out[0]) != 1 {
			t.Fatalf("calls=%d out=%v; want a second attempt that answers", calls, out)
		}
		assertDegradation(t, deg, "")
	})
}

func TestIsLargePackage(t *testing.T) {
	tests := []struct {
		eco, name string
		want      bool
	}{
		{"Debian:12", "linux", true},
		{"Debian:12", "linux-libc-dev", true},
		{"Ubuntu:24.04:LTS", "linux-aws", true},
		{"Alpine:v3.22", "linux-lts", true},
		{"Rocky Linux:9", "kernel", true},
		{"AlmaLinux:9", "kernel-headers", true},
		{"Debian:12", "openssl", false},
		{"Debian:12", "linuxdoc-tools", false},
		{"npm", "linux", false},
		{"Go", "kernel", false},
		{"PyPI", "linux-utils", false},
	}
	for _, tt := range tests {
		t.Run(tt.eco+"/"+tt.name, func(t *testing.T) {
			if got := isLargePackage(tt.eco, tt.name); got != tt.want {
				t.Errorf("isLargePackage(%q, %q) = %v, want %v", tt.eco, tt.name, got, tt.want)
			}
		})
	}
}

// TestLookupTransport_Split sends the kernel apart from everything else, so a
// slow kernel cannot hold the other packages' answer hostage, and merges the
// answers back in the order nox-core asked.
func TestLookupTransport_Split(t *testing.T) {
	tests := []struct {
		name        string
		packages    []string
		wantBatches [][]string
	}{
		{
			name:        "no large package: one request, as before",
			packages:    []string{"openssl", "curl"},
			wantBatches: [][]string{{"openssl", "curl"}},
		},
		{
			name:        "kernel packages each go alone",
			packages:    []string{"openssl", "linux", "curl", "linux-libc-dev"},
			wantBatches: [][]string{{"openssl", "curl"}, {"linux"}, {"linux-libc-dev"}},
		},
		{
			name:        "only the kernel",
			packages:    []string{"linux"},
			wantBatches: [][]string{{"linux"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeIntel{}
			srv := httptest.NewServer(f)
			defer srv.Close()
			var slept []time.Duration
			var mu sync.Mutex
			client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, testPolicy(&slept, &mu))}
			deg := &degrade.Degradations{}
			out, err := osvsource.NewNamed("nox-intelligence", srv.URL, client, deg).
				Lookup(context.Background(), debianQueries(tt.packages...))
			if err != nil {
				t.Fatal(err)
			}
			_, batches, _ := f.snapshot()
			if !reflect.DeepEqual(sortBatches(batches), sortBatches(tt.wantBatches)) {
				t.Errorf("requests = %v, want %v", batches, tt.wantBatches)
			}
			for i, p := range tt.packages {
				if len(out[i]) != 1 || out[i][0].ID != vulnID(p) {
					t.Errorf("query %d (%s) answered %v, want %s", i, p, out[i], vulnID(p))
				}
			}
			assertDegradation(t, deg, "")
		})
	}
}

// TestLookupTransport_Incomplete covers an answer the service marked
// incomplete (#192): it is asked again on its own, because the service keeps
// fetching after it answers; an answer that is still incomplete stays partial
// and is reported, never passed off as complete.
func TestLookupTransport_Incomplete(t *testing.T) {
	tests := []struct {
		name            string
		incompleteCalls int // how many answers mark the kernel incomplete
		wantKernelAsks  int
		wantDeg         degrade.Kind
		wantFull        bool // the kernel's advisory carries its detail
	}{
		{name: "incomplete once, re-ask completes", incompleteCalls: 1, wantKernelAsks: 2, wantFull: true},
		{name: "still incomplete: reported as partial", incompleteCalls: 99, wantKernelAsks: 2, wantDeg: degrade.IntelIncomplete, wantFull: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var kernelAsks int
			var mu sync.Mutex
			f := &fakeIntel{batch: func(_ int, names []string, w http.ResponseWriter) bool {
				status := map[string]string{}
				for _, n := range names {
					if n == "linux" {
						mu.Lock()
						kernelAsks++
						if kernelAsks <= tt.incompleteCalls {
							status["linux"] = "incomplete"
						}
						mu.Unlock()
					}
				}
				writeBatch(w, names, status, true)
				return true
			}}
			srv := httptest.NewServer(f)
			defer srv.Close()
			var slept []time.Duration
			var smu sync.Mutex
			client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, testPolicy(&slept, &smu))}
			deg := &degrade.Degradations{}
			out, err := osvsource.NewNamed("nox-intelligence", srv.URL, client, deg).
				Lookup(context.Background(), debianQueries("openssl", "linux"))
			if err != nil {
				t.Fatal(err)
			}
			if kernelAsks != tt.wantKernelAsks {
				t.Errorf("kernel asked %d times, want %d", kernelAsks, tt.wantKernelAsks)
			}
			if len(out[1]) != 1 {
				t.Fatalf("kernel answered %v", out[1])
			}
			if full := out[1][0].Details != ""; full != tt.wantFull {
				t.Errorf("kernel advisory has detail = %v, want %v", full, tt.wantFull)
			}
			assertDegradation(t, deg, tt.wantDeg)
		})
	}
}

// TestLookupTransport_LearnsIncomplete: a package the service once answered
// incompletely is sent on its own in later batches of the same scan.
func TestLookupTransport_LearnsIncomplete(t *testing.T) {
	f := &fakeIntel{batch: func(_ int, names []string, w http.ResponseWriter) bool {
		status := map[string]string{}
		for _, n := range names {
			if n == "chromium" {
				status[n] = "incomplete"
			}
		}
		writeBatch(w, names, status, true)
		return true
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	var slept []time.Duration
	var mu sync.Mutex
	client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, testPolicy(&slept, &mu))}
	src := osvsource.NewNamed("nox-intelligence", srv.URL, client, nil)

	if _, err := src.Lookup(context.Background(), debianQueries("openssl", "chromium")); err != nil {
		t.Fatal(err)
	}
	_, before, _ := f.snapshot()
	if _, err := src.Lookup(context.Background(), debianQueries("curl", "chromium")); err != nil {
		t.Fatal(err)
	}
	_, all, _ := f.snapshot()
	later := sortBatches(all[len(before):])
	want := sortBatches([][]string{{"curl"}, {"chromium"}, {"chromium"}})
	if !reflect.DeepEqual(later, want) {
		t.Errorf("second lookup sent %v, want %v", later, want)
	}
}

// TestLookupTransport_SplitFailure: when only the kernel's request fails, the
// other packages keep the service's answer and the kernel is reported as not
// answered — so the verifier asks osv.dev for it — rather than the whole
// lookup failing.
func TestLookupTransport_SplitFailure(t *testing.T) {
	f := &fakeIntel{batch: func(_ int, names []string, w http.ResponseWriter) bool {
		if len(names) == 1 && names[0] == "linux" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	var slept []time.Duration
	var mu sync.Mutex
	client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, testPolicy(&slept, &mu))}
	deg := &degrade.Degradations{}
	src := osvsource.NewNamed("nox-intelligence", srv.URL, client, deg)
	out, err := src.Lookup(context.Background(), debianQueries("openssl", "linux"))
	if err != nil {
		t.Fatal(err)
	}
	if len(out[0]) != 1 {
		t.Errorf("openssl lost its answer: %v", out[0])
	}
	if _, ok := src.PartialQueries()[1]; !ok {
		t.Errorf("kernel not reported partial: %v", src.PartialQueries())
	}
	assertDegradation(t, deg, degrade.IntelIncomplete)
	if d := deg.Items(); len(d) == 0 || !strings.Contains(d[0].Detail, "linux") {
		t.Errorf("degradation does not name the kernel: %v", d)
	}
}

// TestLookupTransport_DetailFromBatch: an advisory the batch already carried in
// full is not fetched again from /v1/vulns/{id}; one sent as {id, modified} is.
// Both the current service (full documents, no coverage) and #192 are covered.
func TestLookupTransport_DetailFromBatch(t *testing.T) {
	tests := []struct {
		name        string
		status      map[string]string
		coverage    bool
		wantFetched []string
	}{
		{name: "current server: full documents, no coverage", coverage: false},
		{name: "#192: full documents, complete", coverage: true},
		{
			name:   "#192: kernel cut by the budget stays {id, modified}",
			status: map[string]string{"linux": "incomplete"}, coverage: true,
			wantFetched: []string{vulnID("linux")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeIntel{batch: func(_ int, names []string, w http.ResponseWriter) bool {
				writeBatch(w, names, tt.status, tt.coverage)
				return true
			}}
			srv := httptest.NewServer(f)
			defer srv.Close()
			var slept []time.Duration
			var mu sync.Mutex
			client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, testPolicy(&slept, &mu))}
			out, err := osvsource.NewNamed("nox-intelligence", srv.URL, client, nil).
				Lookup(context.Background(), debianQueries("openssl", "curl", "linux"))
			if err != nil {
				t.Fatal(err)
			}
			_, _, fetched := f.snapshot()
			sort.Strings(fetched)
			if !reflect.DeepEqual(fetched, tt.wantFetched) {
				t.Errorf("fetched %v from /v1/vulns, want %v", fetched, tt.wantFetched)
			}
			for i := range 3 {
				if len(out[i]) != 1 || out[i][0].Details == "" || len(out[i][0].Affected) == 0 {
					t.Errorf("query %d not hydrated: %+v", i, out[i])
				}
			}
		})
	}
}

// TestLookupTransport_IncompleteThroughVerifier: an answer that stays
// incomplete is partial, not unreachable — osv.dev is still asked and its
// records restored for that package, and nothing is called a suppression.
func TestLookupTransport_IncompleteThroughVerifier(t *testing.T) {
	f := &fakeIntel{batch: func(_ int, names []string, w http.ResponseWriter) bool {
		status := map[string]string{}
		for _, n := range names {
			if n == "linux" {
				status[n] = "incomplete"
			}
		}
		writeBatch(w, names, status, true)
		return true
	}}
	srv := httptest.NewServer(f)
	defer srv.Close()

	// The reference knows one more kernel advisory than the service sent.
	ref := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/v1/vulns/") {
			id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			_ = json.NewEncoder(w).Encode(fullDoc(id))
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
			} `json:"queries"`
		}
		_ = json.Unmarshal(body, &req)
		results := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			v := []any{map[string]any{"id": vulnID(q.Package.Name), "modified": "2026-12-01T00:00:00Z"}}
			if q.Package.Name == "linux" {
				v = append(v, map[string]any{"id": "NOX-TEST-linux-extra", "modified": "2026-12-01T00:00:00Z"})
			}
			results[i] = map[string]any{"vulns": v}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	defer ref.Close()

	var slept []time.Duration
	var mu sync.Mutex
	client := &http.Client{Transport: newLookupTransport(http.DefaultTransport, testPolicy(&slept, &mu))}
	deg := &degrade.Degradations{}
	v := vulnsource.NewVerifying(
		func(d *degrade.Degradations) vulnsource.Source {
			return osvsource.NewNamed("nox-intelligence", srv.URL, client, d).WithAcceptDegraded()
		},
		func(d *degrade.Degradations) vulnsource.Source {
			return osvsource.New(ref.URL, &http.Client{Timeout: 5 * time.Second}, d)
		}, deg)

	out, err := v.Lookup(context.Background(), debianQueries("openssl", "linux"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range out[1] {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	if want := []string{"NOX-TEST-linux", "NOX-TEST-linux-extra"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("kernel records = %v, want %v (the reference's extra record restored)", ids, want)
	}
	assertDegradation(t, deg, degrade.IntelIncomplete)
}

func assertDegradation(t *testing.T, deg *degrade.Degradations, want degrade.Kind) {
	t.Helper()
	items := deg.Items()
	if want == "" {
		if len(items) != 0 {
			t.Errorf("unexpected degradations: %v", items)
		}
		return
	}
	kinds := make([]string, len(items))
	for i, d := range items {
		kinds[i] = string(d.Kind)
	}
	if len(items) != 1 || items[0].Kind != want {
		t.Errorf("degradations = %v, want exactly one %s", kinds, want)
	}
}

func sortBatches(b [][]string) []string {
	out := make([]string, len(b))
	for i, names := range b {
		out[i] = fmt.Sprint(names)
	}
	sort.Strings(out)
	return out
}
