package hibp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	httpclient "github.com/faustbrian/go-http-client/v2"
)

type qualificationBody struct {
	io.Reader
	closed atomic.Int32
}

func (b *qualificationBody) Close() error {
	b.closed.Add(1)
	return nil
}

type qualificationTransport struct {
	roundTrip cleanupTransportFunc
	closed    atomic.Int32
}

func (t *qualificationTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return t.roundTrip(request)
}

func (t *qualificationTransport) CloseIdleConnections() { t.closed.Add(1) }

func TestCheckerResponseCleanupAndBorrowedTransportSurviveEveryReadOutcome(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		status int
		reader func(string) io.Reader
		want   error
	}{
		{"match", http.StatusOK, func(row string) io.Reader { return strings.NewReader(row) }, nil},
		{"redirect", http.StatusTemporaryRedirect, func(row string) io.Reader { return strings.NewReader(row) }, ErrProviderUnavailable},
		{"server-error", http.StatusServiceUnavailable, func(row string) io.Reader { return strings.NewReader(row) }, ErrProviderUnavailable},
		{"malformed-tail", http.StatusOK, func(row string) io.Reader { return strings.NewReader(row + "invalid\n") }, ErrMalformedRange},
		{"partial-body", http.StatusOK, func(row string) io.Reader { return &brokenRangeReader{data: []byte(row)} }, ErrProviderUnavailable},
		{"oversized-tail", http.StatusOK, func(row string) io.Reader { return strings.NewReader(row + strings.Repeat("X", 1024)) }, ErrMalformedRange},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			const raw = "synthetic-response-cleanup"
			request := requestFor(t, raw)
			derived, err := deriveCandidate(context.Background(), request.Candidate, testConfig().MaxCandidateBytes)
			if err != nil {
				t.Fatal(err)
			}
			defer derived.clear()
			row := fmt.Sprintf("%s:17\n", derived.suffix[:])
			var calls atomic.Int32
			bodies := make(chan *qualificationBody, 3)
			transport := &qualificationTransport{}
			transport.roundTrip = func(actual *http.Request) (*http.Response, error) {
				call := calls.Add(1)
				if actual.URL.Scheme != "https" || actual.URL.Host != "api.pwnedpasswords.com" || actual.URL.Path != "/range/"+string(derived.prefix[:]) || actual.URL.RawQuery != "" {
					t.Error("cleanup path changed the fixed prefix-only endpoint")
				}
				status, reader := http.StatusOK, io.Reader(strings.NewReader(row))
				if call == 1 {
					status, reader = scenario.status, scenario.reader(row)
				}
				body := &qualificationBody{Reader: reader}
				bodies <- body
				header := make(http.Header)
				header.Set("Location", "https://example.com/not-a-range")
				return &http.Response{StatusCode: status, Body: body, Header: header, Request: actual}, nil
			}
			borrowed, err := httpclient.New(httpclient.Config{Transport: transport})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = borrowed.Close() })
			wall := &testClock{}
			wall.nanos.Store(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano())
			checker, err := New(testConfig(), borrowed, wall)
			if err != nil {
				t.Fatal(err)
			}
			client := checker.(*Client)
			t.Cleanup(func() { _ = client.Close(context.Background()) })

			first, err := client.Check(context.Background(), request)
			firstBody := receive(t, bodies)
			if firstBody.closed.Load() != 1 || calls.Load() != 1 {
				t.Fatal("Check returned before body cleanup, closed it twice, or retried privately")
			}
			if scenario.want != nil {
				var classified *CheckError
				wantOutcome := OutcomeUnavailable
				if errors.Is(scenario.want, ErrMalformedRange) {
					wantOutcome = OutcomeMalformed
				}
				if !errors.Is(err, scenario.want) || !errors.As(err, &classified) || classified.Outcome != wantOutcome || first.Outcome != wantOutcome || first.BreachCount != 0 || !first.ProviderValidUntil.IsZero() {
					t.Fatal("failed response retained the matched prefix's usable evidence or lost its classification", err)
				}
			} else if err != nil || first.Outcome != OutcomeMatch || first.BreachCount != 17 {
				t.Fatal("body cleanup discarded complete positive provider evidence", err)
			}

			retry := requestFor(t, raw)
			retry.TenantID = "other-tenant"
			retry.SubjectScope = "other-subject"
			second, err := client.Check(context.Background(), retry)
			if err != nil || second.Outcome != OutcomeMatch || second.BreachCount != 17 || second.TenantID != retry.TenantID || second.SubjectScope != retry.SubjectScope || second.ReplayID != retry.ReplayID {
				t.Fatal("clean retry lost positive provider evidence or reused the first caller's binding", err)
			}
			wantReads := int32(1)
			if scenario.want != nil {
				wantReads = 2
				if retryBody := receive(t, bodies); retryBody.closed.Load() != 1 {
					t.Fatal("fresh retry returned before closing its response body")
				}
			}
			if calls.Load() != wantReads {
				t.Fatal("failure was cached or a complete successful range was not reused")
			}
			if err := request.Candidate.Use(func(candidate []byte) error {
				if string(candidate) != raw {
					t.Error("response cleanup changed the caller-owned candidate")
				}
				return nil
			}); err != nil {
				t.Fatal("response cleanup retained the caller's candidate borrow", err)
			}

			if err := client.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			if transport.closed.Load() != 0 {
				t.Fatal("checker shutdown closed the borrowed transport's idle connections")
			}
			probe, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.pwnedpasswords.com/range/"+string(derived.prefix[:]), nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := borrowed.Do(probe)
			if err != nil {
				t.Fatal("checker shutdown closed the caller-owned HTTP primitive", err)
			}
			if err := response.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if probeBody := receive(t, bodies); probeBody.closed.Load() != 1 || calls.Load() != wantReads+1 {
				t.Fatal("borrowed HTTP primitive did not retain independent response ownership")
			}
		})
	}
}
