// Package faketransport answers HTTP requests from a list, for tests that run on
// the fake clock of testing/synctest, where a real connection can't be used.
package faketransport

import (
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ErrCut is what a dropped connection reports.
var ErrCut = &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}

// Answer is one answer of the server.
type Answer struct {
	Status     int
	Body       string
	Cut        bool          // the connection drops after Body
	RetryAfter string        // the Retry-After header
	Err        error         // no answer at all, but this error
	Takes      time.Duration // how long the answer takes
}

// Transport gives the answers in order and repeats the last one.
type Transport struct {
	Answers  []Answer
	Requests int
	Open     int // bodies handed out and not closed
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	a := t.Answers[min(t.Requests, len(t.Answers)-1)]
	t.Requests++
	select {
	case <-time.After(a.Takes):
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	if a.Err != nil {
		return nil, a.Err
	}
	t.Open++
	h := http.Header{}
	if a.RetryAfter != "" {
		h.Set("Retry-After", a.RetryAfter)
	}
	return &http.Response{StatusCode: a.Status, Header: h, Request: req, Body: &body{Reader: strings.NewReader(a.Body), cut: a.Cut, t: t}}, nil
}

type body struct {
	io.Reader
	cut bool
	t   *Transport
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if errors.Is(err, io.EOF) && b.cut {
		err = ErrCut
	}
	return n, err
}

// Close implements io.Closer.
func (b *body) Close() error { b.t.Open--; return nil }
