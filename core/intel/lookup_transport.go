package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	osvsource "github.com/nox-hq/nox-core/vulnsource/osv"
)

// NewLookupClient returns the HTTP client dependency scanning uses to ask NOX
// Intelligence for advisories (the OSV wire protocol nox-core's osv.Source
// speaks). It is for that source only: the osv.dev reference keeps a plain
// client, so the verifier still checks the service against an answer this
// transport did not shape.
//
// The protocol lives in nox-core, pinned by this module, so what the service
// needs from a client for a large scan is done here, at the one seam nox owns:
// the transport.
//
//   - Each querybatch attempt gets its own deadline (45 s), not a 30 s timeout
//     shared by the whole request, and a timeout, a 502/503/504 or a dropped
//     connection is tried again after about 2 s and then 5 s. The service keeps
//     fetching after a client hangs up, so a second attempt usually finds a
//     warm cache.
//   - Packages that page heavily (the kernel: about 2,450 Debian advisories)
//     and packages the service has already answered incompletely in this scan
//     go in requests of their own, so they cannot hold every other package's
//     answer hostage.
//   - A package the service answers incompletely (nox_coverage incomplete) is
//     asked once more. If it is still incomplete it stays so on the wire, and
//     nox-core reports it and has osv.dev answer for it.
//   - An advisory the batch already carried in full is served to nox-core's
//     detail fetch from that copy instead of asked for again (about 3,000
//     requests for one Debian image).
//
// Every one of these is a no-op against a service that sends no coverage, and
// a response is passed through byte for byte when nothing was split or
// re-asked.
func NewLookupClient() *http.Client {
	return &http.Client{Transport: newLookupTransport(http.DefaultTransport, defaultLookupPolicy())}
}

// lookupPolicy bounds the transport. Tests shrink the durations and record
// sleeps instead of sleeping.
type lookupPolicy struct {
	// attemptTimeout bounds one querybatch attempt, including reading the
	// answer. The service answers within its own 22 s budget (#192); OSV's
	// paging of the kernel alone has taken 15-30 s before that.
	attemptTimeout time.Duration
	// requestTimeout bounds every other request, as the shared client
	// timeout did.
	requestTimeout time.Duration
	// totalBudget bounds one querybatch call, every attempt and wait
	// included, so a service that never answers costs a scan minutes, not
	// attempts × timeout per batch.
	totalBudget time.Duration
	// backoffs[i] is the wait before retry i+1; its length is the retry count.
	backoffs []time.Duration
	// splitConcurrency bounds the requests one split batch has in flight.
	splitConcurrency int
	// memoLimit bounds the bytes of advisory documents held for detail
	// fetches; past it a document is simply fetched again, as before.
	memoLimit int

	jitter func(time.Duration) time.Duration
	sleep  func(context.Context, time.Duration) error
}

func defaultLookupPolicy() lookupPolicy {
	return lookupPolicy{
		attemptTimeout:   45 * time.Second,
		requestTimeout:   30 * time.Second,
		totalBudget:      150 * time.Second,
		backoffs:         []time.Duration{2 * time.Second, 5 * time.Second},
		splitConcurrency: 4,
		memoLimit:        128 << 20,
		jitter: func(d time.Duration) time.Duration {
			// +/-20%, so batches that failed together do not retry together.
			return d - d/5 + rand.N(2*d/5+1) //nolint:gosec // jitter, not security
		},
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
}

// maxBatchBody caps one querybatch answer read into memory. A Debian image's
// answer is about 30 MB uncompressed.
const maxBatchBody = 1 << 30

// maxLearned bounds the set of packages remembered as answered incompletely.
const maxLearned = 4096

type lookupTransport struct {
	base   http.RoundTripper
	policy lookupPolicy

	mu sync.Mutex
	// learned holds "ecosystem\x00name" of packages the service answered
	// incompletely earlier in this client's life.
	learned map[string]struct{}
	// memo holds full advisory documents from batch answers, by id, until
	// nox-core asks for them.
	memo      map[string][]byte
	memoBytes int
}

func newLookupTransport(base http.RoundTripper, p lookupPolicy) *lookupTransport {
	return &lookupTransport{base: base, policy: p, learned: map[string]struct{}{}, memo: map[string][]byte{}}
}

// RoundTrip handles querybatch and advisory-detail requests as described on
// NewLookupClient, and forwards everything else with a per-request deadline.
func (t *lookupTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	switch {
	case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/v1/querybatch"):
		return t.batch(req)
	case req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/v1/vulns/"):
		id := req.URL.Path[strings.LastIndex(req.URL.Path, "/v1/vulns/")+len("/v1/vulns/"):]
		if doc, ok := t.takeMemo(id); ok {
			return syntheticResponse(req, http.StatusOK, doc), nil
		}
	}
	return t.forward(req, t.policy.requestTimeout)
}

// forward sends req with a deadline that lasts until its body is closed.
func (t *lookupTransport) forward(req *http.Request, timeout time.Duration) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	resp, err := t.base.RoundTrip(req.Clone(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

// Close closes the body and releases the request's deadline.
func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// wireQuery is the part of a query this transport reads; the query itself is
// sent on exactly as nox-core wrote it.
type wireQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
}

func (q wireQuery) key() string { return q.Package.Ecosystem + "\x00" + q.Package.Name }

// wireResult is the part of one answer this transport reads.
type wireResult struct {
	Vulns    []json.RawMessage   `json:"vulns"`
	Coverage *osvsource.Coverage `json:"nox_coverage"`
}

func (r wireResult) incomplete() bool {
	return r.Coverage != nil && r.Coverage.Status == osvsource.CoverageIncomplete
}

// batchAnswer is one successful querybatch answer: the raw results in query
// order, and the raw body for passing through untouched.
type batchAnswer struct {
	body    []byte
	results []json.RawMessage
	header  http.Header
}

func (t *lookupTransport) batch(req *http.Request) (*http.Response, error) {
	reqBody, err := readRequestBody(req)
	if err != nil {
		return nil, err
	}
	var in struct {
		Queries []json.RawMessage `json:"queries"`
	}
	if err := json.Unmarshal(reqBody, &in); err != nil {
		// Not a batch this transport understands: send it as it is.
		return t.sendWithRetry(req, reqBody, deadlineFor(req.Context(), t.policy.totalBudget))
	}
	queries := make([]wireQuery, len(in.Queries))
	for i, raw := range in.Queries {
		_ = json.Unmarshal(raw, &queries[i])
	}

	ctx, cancel := context.WithTimeout(req.Context(), t.policy.totalBudget)
	defer cancel()
	deadline, _ := ctx.Deadline()

	groups := t.split(queries)
	if len(groups) == 1 {
		resp, err := t.sendWithRetry(req, reqBody, deadline)
		if err != nil || resp.StatusCode != http.StatusOK {
			return resp, err
		}
		ans, err := readAnswer(resp)
		if err != nil {
			return nil, err
		}
		results := ans.results
		t.learn(queries, results)
		reasked := t.reaskIncomplete(ctx, req, in.Queries, queries, results, deadline)
		t.hold(results)
		if !reasked {
			return answerResponse(req, ans.header, ans.body), nil
		}
		return answerResponse(req, ans.header, mergedBody(results)), nil
	}

	results := make([]json.RawMessage, len(queries))
	var (
		wg      sync.WaitGroup
		sem     = make(chan struct{}, max(1, t.policy.splitConcurrency))
		failed  = make([]error, len(groups))
		answers = make([]batchAnswer, len(groups))
	)
	for g, idx := range groups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			answers[g], failed[g] = t.ask(req, in.Queries, idx, deadline)
		}()
	}
	wg.Wait()

	var header http.Header
	var firstErr error
	answered := 0
	for g, idx := range groups {
		if err := failed[g]; err != nil {
			if firstErr == nil {
				firstErr = err
			}
			for _, i := range idx {
				results[i] = notAnswered(err)
			}
			continue
		}
		answered++
		if header == nil {
			header = answers[g].header
		}
		for k, i := range idx {
			results[i] = answers[g].results[k]
		}
	}
	if answered == 0 {
		// Nothing answered: the lookup failed, exactly as an unsplit one
		// would have.
		return nil, firstErr
	}
	t.learn(queries, results)
	t.reaskIncomplete(ctx, req, in.Queries, queries, results, deadline)
	t.hold(results)
	return answerResponse(req, header, mergedBody(results)), nil
}

// split groups query indices: every large or learned package alone, the rest
// together, in the order nox-core asked.
func (t *lookupTransport) split(queries []wireQuery) [][]int {
	var rest []int
	var alone [][]int
	t.mu.Lock()
	for i, q := range queries {
		_, learned := t.learned[q.key()]
		if learned || isLargePackage(q.Package.Ecosystem, q.Package.Name) {
			alone = append(alone, []int{i})
			continue
		}
		rest = append(rest, i)
	}
	t.mu.Unlock()
	if len(rest) > 0 {
		return append([][]int{rest}, alone...)
	}
	return alone
}

// ask sends the queries at idx as one batch, with retries, and returns their
// answers. A status other than 200, or an answer of the wrong length, is a
// failure of that group alone.
func (t *lookupTransport) ask(req *http.Request, raw []json.RawMessage, idx []int, deadline time.Time) (batchAnswer, error) {
	body := batchBody(raw, idx)
	resp, err := t.sendWithRetry(req, body, deadline)
	if err != nil {
		return batchAnswer{}, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return batchAnswer{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	ans, err := readAnswer(resp)
	if err != nil {
		return batchAnswer{}, err
	}
	if len(ans.results) != len(idx) {
		return batchAnswer{}, fmt.Errorf("answered %d of %d queries", len(ans.results), len(idx))
	}
	return ans, nil
}

// reaskIncomplete asks once more, in one request of their own, for the
// queries the service answered incompletely, after the first backoff: the
// service goes on fetching after it answers. An answer that comes back
// complete replaces the incomplete one; anything else leaves it as it was.
// It reports whether any result was replaced.
func (t *lookupTransport) reaskIncomplete(ctx context.Context, req *http.Request, raw []json.RawMessage, queries []wireQuery, results []json.RawMessage, deadline time.Time) bool {
	var idx []int
	for i, r := range results {
		var wr wireResult
		if i < len(queries) && json.Unmarshal(r, &wr) == nil && wr.incomplete() {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return false
	}
	if len(t.policy.backoffs) > 0 {
		if err := t.policy.sleep(ctx, t.policy.jitter(t.policy.backoffs[0])); err != nil {
			return false
		}
	}
	ans, err := t.askOnce(req, batchBody(raw, idx), deadline)
	if err != nil || len(ans.results) != len(idx) {
		return false
	}
	replaced := false
	for k, i := range idx {
		var wr wireResult
		if json.Unmarshal(ans.results[k], &wr) == nil && wr.Coverage != nil &&
			wr.Coverage.Status == osvsource.CoverageComplete {
			results[i] = ans.results[k]
			replaced = true
		}
	}
	return replaced
}

// askOnce is a single attempt, used for the re-ask: it is already the second
// request for those packages, and an incomplete answer is in hand.
func (t *lookupTransport) askOnce(req *http.Request, body []byte, deadline time.Time) (batchAnswer, error) {
	resp, err := t.attempt(req, body, deadline)
	if err != nil {
		return batchAnswer{}, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return batchAnswer{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	return readAnswer(resp)
}

// learn remembers the packages the service answered incompletely, so later
// batches of this scan send each of them on its own.
func (t *lookupTransport) learn(queries []wireQuery, results []json.RawMessage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, r := range results {
		var wr wireResult
		if i >= len(queries) || json.Unmarshal(r, &wr) != nil || !wr.incomplete() {
			continue
		}
		if len(t.learned) < maxLearned {
			t.learned[queries[i].key()] = struct{}{}
		}
	}
}

// hold keeps the full advisory documents of an answer for nox-core's detail
// fetch, within the policy's byte limit.
func (t *lookupTransport) hold(results []json.RawMessage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range results {
		var wr wireResult
		if json.Unmarshal(r, &wr) != nil {
			continue
		}
		for _, v := range wr.Vulns {
			id, full := fullDocument(v)
			if !full {
				continue
			}
			if _, have := t.memo[id]; have || t.memoBytes+len(v) > t.policy.memoLimit {
				continue
			}
			t.memo[id] = append([]byte(nil), v...)
			t.memoBytes += len(v)
		}
	}
}

// takeMemo hands out a held document once; nox-core fetches each id at most
// once per lookup, and a later lookup's batch answer brings it back.
func (t *lookupTransport) takeMemo(id string) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	doc, ok := t.memo[id]
	if ok {
		delete(t.memo, id)
		t.memoBytes -= len(doc)
	}
	return doc, ok
}

// fullDocument reports whether a batch record already carries what the detail
// fetch exists to add. OSV.dev's own querybatch, and the service for an
// advisory it could not hydrate in time, send only {id, modified}.
func fullDocument(raw json.RawMessage) (string, bool) {
	var v struct {
		ID       string            `json:"id"`
		Details  string            `json:"details"`
		Affected []json.RawMessage `json:"affected"`
	}
	if json.Unmarshal(raw, &v) != nil || v.ID == "" {
		return "", false
	}
	return v.ID, v.Details != "" || len(v.Affected) > 0
}

// sendWithRetry sends body to req's URL until an answer that is not worth
// asking again, the retries run out, or the deadline would pass. The last
// response or error is returned as nox-core would have seen it.
func (t *lookupTransport) sendWithRetry(req *http.Request, body []byte, deadline time.Time) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := t.attempt(req, body, deadline)
		if req.Context().Err() != nil {
			if resp != nil {
				_ = resp.Body.Close()
			}
			return nil, req.Context().Err()
		}
		if !retryable(resp, err) || attempt >= len(t.policy.backoffs) {
			return resp, err
		}
		wait := t.policy.jitter(t.policy.backoffs[attempt])
		if time.Until(deadline) < wait+time.Second {
			return resp, err
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		if serr := t.policy.sleep(req.Context(), wait); serr != nil {
			return nil, serr
		}
	}
}

// attempt sends one request and reads the whole answer within the attempt's
// deadline, so a body that stalls half-way is a timeout like any other.
func (t *lookupTransport) attempt(req *http.Request, body []byte, deadline time.Time) (*http.Response, error) {
	ctx, cancel := context.WithDeadline(req.Context(), deadline)
	defer cancel()
	ctx, cancelAttempt := context.WithTimeout(ctx, t.policy.attemptTimeout)
	defer cancelAttempt()

	out := req.Clone(ctx)
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }

	resp, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBatchBody+1))
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("reading querybatch answer: %w", err)
	}
	if len(data) > maxBatchBody {
		return nil, errors.New("querybatch answer exceeds 1 GiB")
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.Request = req
	return resp, nil
}

// retryable reports whether a failed attempt may not repeat: any transport
// error (a timeout, a refused or dropped connection) or a gateway status.
// Every other status is the service's answer.
func retryable(resp *http.Response, err error) bool {
	if err != nil {
		return true
	}
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// isLargePackage reports whether a package is one whose advisories OSV pages
// for many seconds: the Linux kernel, under every distribution's names for it.
// Only distribution ecosystems are considered ("Debian:12", "Rocky Linux:9");
// an npm package called linux is not the kernel.
func isLargePackage(ecosystem, name string) bool {
	switch {
	case strings.HasPrefix(ecosystem, "Debian:"), strings.HasPrefix(ecosystem, "Ubuntu:"),
		strings.HasPrefix(ecosystem, "Alpine:"):
		return name == "linux" || strings.HasPrefix(name, "linux-")
	case strings.HasPrefix(ecosystem, "AlmaLinux:"), strings.HasPrefix(ecosystem, "Rocky Linux:"):
		return name == "kernel" || strings.HasPrefix(name, "kernel-")
	}
	return false
}

// notAnswered is the result for a query whose request failed while others in
// the same lookup were answered. "unavailable" is the service's own word for
// "no source answered this query", so nox-core reports the package as not
// checked (intel_incomplete) and the verifier has osv.dev answer for it,
// instead of the whole lookup failing.
func notAnswered(err error) json.RawMessage {
	b, _ := json.Marshal(wireResult{
		Vulns: []json.RawMessage{},
		Coverage: &osvsource.Coverage{
			Status: osvsource.CoverageUnavailable,
			Reason: "nox client: the request for this package failed: " + err.Error(),
		},
	})
	return b
}

func batchBody(raw []json.RawMessage, idx []int) []byte {
	qs := make([]json.RawMessage, len(idx))
	for k, i := range idx {
		qs[k] = raw[i]
	}
	b, _ := json.Marshal(struct {
		Queries []json.RawMessage `json:"queries"`
	}{qs})
	return b
}

func mergedBody(results []json.RawMessage) []byte {
	b, _ := json.Marshal(struct {
		Results []json.RawMessage `json:"results"`
	}{results})
	return b
}

func readRequestBody(req *http.Request) ([]byte, error) {
	if req.Body == nil {
		return nil, nil
	}
	defer func() { _ = req.Body.Close() }()
	return io.ReadAll(req.Body)
}

func readAnswer(resp *http.Response) (batchAnswer, error) {
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return batchAnswer{}, err
	}
	var br struct {
		Results []json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(body, &br); err != nil {
		return batchAnswer{}, fmt.Errorf("decoding querybatch answer: %w", err)
	}
	return batchAnswer{body: body, results: br.Results, header: resp.Header}, nil
}

func deadlineFor(ctx context.Context, budget time.Duration) time.Time {
	d := time.Now().Add(budget)
	if cd, ok := ctx.Deadline(); ok && cd.Before(d) {
		return cd
	}
	return d
}

func answerResponse(req *http.Request, header http.Header, body []byte) *http.Response {
	resp := syntheticResponse(req, http.StatusOK, body)
	if header != nil {
		resp.Header = header.Clone()
		resp.Header.Del("Content-Encoding")
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return resp
}

func syntheticResponse(req *http.Request, status int, body []byte) *http.Response {
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(body))}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
