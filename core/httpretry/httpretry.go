// Package httpretry asks a server again when the network or the server failed
// for a moment. An answer that says something about what was asked for (404, 403)
// is final. The plugin registry (Get) and the reader of base images (Do) use it.
package httpretry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

const (
	attempts = 3
	// firstPause is the pause after the first attempt; the next one is three
	// times as long.
	firstPause = time.Second
	// maxElapsed is the time after which no further attempt starts, pauses and
	// attempts together, so that a registry that is down does not hold up a CI
	// run. An attempt that is running ends with the client's own timeout.
	maxElapsed = time.Minute
)

// StatusError is an answer other than 200.
type StatusError struct {
	Code int
	// Attempts is how often the server was asked.
	Attempts int
}

func (e *StatusError) Error() string { return fmt.Sprintf("HTTP %d", e.Code) + counted(e.Attempts) }

// counted names the attempts when there was more than one.
func counted(n int) string {
	if n < 2 {
		return ""
	}
	return fmt.Sprintf(" (%d attempts)", n)
}

// Get requests url and hands the body to use, once per attempt that was answered
// with 200. use has to start afresh each time. Its own errors are final: only
// the connection failing under it leads to another attempt.
func Get(ctx context.Context, client *http.Client, url string, use func(io.Reader) error) error {
	return Do(ctx, func() (time.Duration, bool, error) { return get(ctx, client, url, use) })
}

// Do calls try until it succeeds, or until its failure is final: again is whether
// it may be gone the next time, wait what the server asked for. No attempt starts
// that the context's deadline leaves no time for. The error says how often it was
// tried.
func Do(ctx context.Context, try func() (wait time.Duration, again bool, err error)) error {
	start := time.Now()
	pause := firstPause
	for n := 1; ; n++ {
		wait, again, err := try()
		if err == nil {
			return nil
		}
		wait = max(wait, pause)
		pause *= 3
		deadline, limited := ctx.Deadline()
		if !again || n == attempts || wait > maxElapsed-time.Since(start) || limited && time.Until(deadline) <= wait {
			return withAttempts(err, n)
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func withAttempts(err error, n int) error {
	var status *StatusError
	if errors.As(err, &status) {
		status.Attempts = n
		return err
	}
	if n < 2 {
		return err
	}
	return fmt.Errorf("%w%s", err, counted(n))
}

// get is one attempt. again is whether the failure may be gone the next time, wait
// what the server asked for with Retry-After.
func get(ctx context.Context, client *http.Client, url string, use func(io.Reader) error) (wait time.Duration, again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return 0, false, fmt.Errorf("creating request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, Dropped(err), err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return RetryAfter(resp), momentary(resp.StatusCode), &StatusError{Code: resp.StatusCode}
	}
	body := &Watched{R: resp.Body}
	err = use(body)
	return 0, body.Failed, err
}

// Watched notes whether reading failed, to tell a broken connection from an error
// of the reader's own.
type Watched struct {
	R      io.Reader
	Failed bool
}

// Read implements io.Reader.
func (w *Watched) Read(p []byte) (int, error) {
	n, err := w.R.Read(p)
	w.Failed = w.Failed || (err != nil && !errors.Is(err, io.EOF))
	return n, err
}

func momentary(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// Dropped reports a timeout or a connection that broke before the answer. A
// refused certificate, an unknown host or a refused connection is neither.
func Dropped(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
		return true
	}
	op, ok := errors.AsType[*net.OpError](err)
	return ok && (op.Op == "read" || op.Op == "write")
}

// RetryAfter reads the header, given in seconds or as a date.
func RetryAfter(resp *http.Response) time.Duration {
	h := resp.Header.Get("Retry-After")
	if s, err := strconv.Atoi(h); err == nil {
		return min(time.Duration(s), 24*60*60) * time.Second
	}
	if at, err := http.ParseTime(h); err == nil {
		return time.Until(at)
	}
	return 0
}
