package httpretry

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nox-hq/nox/core/httpretry/faketransport"
)

type answer = faketransport.Answer

func TestGet(t *testing.T) {
	fine := answer{Status: 200, Body: "file"}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	in := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(http.TimeFormat) }
	errOwn := errors.New("disk full")
	for name, tc := range map[string]struct {
		answers  func() []answer
		use      error         // what the caller's own function returns
		timeout  time.Duration // of the client
		cancel   time.Duration // when the command is cancelled
		requests int
		took     time.Duration
		err      string
	}{
		"fine":                {answers: list(fine), requests: 1},
		"429":                 {answers: list(answer{Status: 429}, fine), requests: 2, took: time.Second},
		"502":                 {answers: list(answer{Status: 502}, fine), requests: 2, took: time.Second},
		"503":                 {answers: list(answer{Status: 503}, fine), requests: 2, took: time.Second},
		"504":                 {answers: list(answer{Status: 504}, fine), requests: 2, took: time.Second},
		"the pause grows":     {answers: list(answer{Status: 503}, answer{Status: 503}, fine), requests: 3, took: 4 * time.Second},
		"error to the end":    {answers: list(answer{Status: 503}), requests: 3, took: 4 * time.Second, err: "HTTP 503 (3 attempts)"},
		"the last error":      {answers: list(answer{Status: 503}, answer{Status: 404}), requests: 2, took: time.Second, err: "HTTP 404 (2 attempts)"},
		"404":                 {answers: list(answer{Status: 404}), requests: 1, err: "HTTP 404"},
		"403":                 {answers: list(answer{Status: 403}), requests: 1, err: "HTTP 403"},
		"500":                 {answers: list(answer{Status: 500}), requests: 1, err: "HTTP 500"},
		"dropped":             {answers: list(answer{Err: faketransport.ErrCut}, fine), requests: 2, took: time.Second},
		"closed unanswered":   {answers: list(answer{Err: io.EOF}, fine), requests: 2, took: time.Second},
		"half an answer":      {answers: list(answer{Err: io.ErrUnexpectedEOF}, fine), requests: 2, took: time.Second},
		"cut off":             {answers: list(answer{Status: 200, Body: "fi", Cut: true}, fine), requests: 2, took: time.Second},
		"refused":             {answers: list(answer{Err: refused}), requests: 1, err: `Get "https://registry.test/f": dial tcp: connection refused`},
		"wrong certificate":   {answers: list(answer{Err: x509.UnknownAuthorityError{}}), requests: 1, err: `Get "https://registry.test/f": x509: certificate signed by unknown authority`},
		"timeout":             {answers: list(answer{Status: 200, Takes: time.Hour}, fine), timeout: 5 * time.Second, requests: 2, took: 6 * time.Second},
		"a slow server":       {answers: list(answer{Status: 200, Takes: time.Hour}), timeout: 30 * time.Second, requests: 2, took: 61 * time.Second, err: `Get "https://registry.test/f": context deadline exceeded (2 attempts)`},
		"error of the caller": {answers: list(fine), use: errOwn, requests: 1, err: "disk full"},
		"Retry-After":         {answers: list(answer{Status: 429, RetryAfter: "20"}, fine), requests: 2, took: 20 * time.Second},
		"Retry-After 0":       {answers: list(answer{Status: 429, RetryAfter: "0"}, fine), requests: 2, took: time.Second},
		"Retry-After -5":      {answers: list(answer{Status: 429, RetryAfter: "-5"}, fine), requests: 2, took: time.Second},
		"Retry-After, date": {answers: func() []answer {
			return []answer{{Status: 503, RetryAfter: in(20 * time.Second)}, fine}
		}, requests: 2, took: 20 * time.Second},
		"Retry-After, past date": {answers: func() []answer {
			return []answer{{Status: 503, RetryAfter: in(-time.Hour)}, fine}
		}, requests: 2, took: time.Second},
		"Retry-After, unreadable":   {answers: list(answer{Status: 503, RetryAfter: "soon"}, fine), requests: 2, took: time.Second},
		"Retry-After, too long":     {answers: list(answer{Status: 429, RetryAfter: "61"}), requests: 1, err: "HTTP 429"},
		"Retry-After, in centuries": {answers: list(answer{Status: 503, RetryAfter: "Fri, 31 Dec 9999 23:59:59 GMT"}), requests: 1, err: "HTTP 503"},
		"Retry-After, enormous":     {answers: list(answer{Status: 429, RetryAfter: "9223372036854775807"}), requests: 1, err: "HTTP 429"},
		"cancelled while waiting":   {answers: list(answer{Status: 429, RetryAfter: "30"}), cancel: 2 * time.Second, requests: 1, took: 2 * time.Second, err: "context canceled"},
		"cancelled while asking":    {answers: list(answer{Status: 200, Takes: time.Hour}), cancel: 2 * time.Second, requests: 1, took: 2 * time.Second, err: `Get "https://registry.test/f": context canceled`},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.cancel > 0 {
					time.AfterFunc(tc.cancel, cancel)
				}
				tr := &faketransport.Transport{Answers: tc.answers()}
				start, got := time.Now(), ""
				err := Get(ctx, &http.Client{Transport: tr, Timeout: tc.timeout}, "https://registry.test/f", func(r io.Reader) error {
					b, err := io.ReadAll(r)
					got = string(b)
					return errors.Join(err, tc.use)
				})
				if took := time.Since(start); took != tc.took {
					t.Errorf("took %v, want %v", took, tc.took)
				}
				if tr.Requests != tc.requests || tr.Open != 0 {
					t.Errorf("%d requests, want %d; %d answers left open", tr.Requests, tc.requests, tr.Open)
				}
				if msg := text(err); msg != tc.err {
					t.Errorf("error %q, want %q", msg, tc.err)
				}
				if tc.err == "" && got != "file" {
					t.Errorf("read %q", got)
				}
				if tc.use != nil && !errors.Is(err, tc.use) {
					t.Errorf("the caller's error is lost: %v", err)
				}
			})
		})
	}
}

func list(a ...answer) func() []answer { return func() []answer { return a } }

// text is the message, without the note net/http adds to a timeout or leaves out,
// depending on which of its timers is first.
func text(err error) string {
	if err == nil {
		return ""
	}
	return strings.Replace(err.Error(), " (Client.Timeout exceeded while awaiting headers)", "", 1)
}
