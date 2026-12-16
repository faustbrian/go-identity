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

type cancelledRangeTail struct {
	first   string
	request context.Context
	waiting chan struct{}
	closed  chan struct{}
}

func (b *cancelledRangeTail) Read(p []byte) (int, error) {
	if b.first != "" {
		n := copy(p, b.first)
		b.first = b.first[n:]
		return n, nil
	}
	close(b.waiting)
	<-b.request.Done()
	// A finite final read may complete after cancellation. A previously parsed
	// matching row must not become evidence when this read returns.
	return copy(p, "00000000000000000000000000000000000:0\n"), io.EOF
}

func (b *cancelledRangeTail) Close() error {
	close(b.closed)
	return nil
}

func TestCheckerCancellationAfterMatchingRowNeverCachesPartialEvidence(t *testing.T) {
	const candidate = "synthetic-partial-cancellation"
	request := requestFor(t, candidate)
	derived, err := deriveCandidate(context.Background(), request.Candidate, testConfig().MaxCandidateBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer derived.clear()
	row := fmt.Sprintf("%s:17\n", derived.suffix[:])
	waiting, closed := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	transport, err := httpclient.New(httpclient.Config{Transport: cleanupTransportFunc(func(actual *http.Request) (*http.Response, error) {
		body := io.ReadCloser(io.NopCloser(strings.NewReader(row)))
		if calls.Add(1) == 1 {
			body = &cancelledRangeTail{first: row, request: actual.Context(), waiting: waiting, closed: closed}
		}
		return &http.Response{StatusCode: http.StatusOK, Body: body, Header: make(http.Header), Request: actual}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Close() })
	wall := &testClock{}
	wall.nanos.Store(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	checker, err := New(testConfig(), transport, wall)
	if err != nil {
		t.Fatal(err)
	}
	client := checker.(*Client)
	t.Cleanup(func() { _ = client.Close(context.Background()) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := launch(client, ctx, request)
	receive(t, waiting)
	cancel()
	reply := receive(t, first)
	var classified *CheckError
	if !errors.Is(reply.err, context.Canceled) || !errors.As(reply.err, &classified) || classified.Outcome != OutcomeCancelled || reply.result.Outcome != OutcomeCancelled || reply.result.BreachCount != 0 || !reply.result.ProviderValidUntil.IsZero() {
		t.Fatal("cancellation after a matching row returned usable evidence or lost its classification", reply.err)
	}
	receive(t, closed)
	if calls.Load() != 1 {
		t.Fatal("cancelled response caused a private retry")
	}

	retry := requestFor(t, candidate)
	retry.TenantID = "other-tenant"
	retry.SubjectScope = "other-subject"
	result, err := client.Check(context.Background(), retry)
	if err != nil || result.Outcome != OutcomeMatch || result.BreachCount != 17 || calls.Load() != 2 || result.TenantID != retry.TenantID || result.SubjectScope != retry.SubjectScope || result.ReplayID != retry.ReplayID {
		t.Fatal("cancelled partial response was cached or fresh retry lost caller binding", err)
	}
	cached, err := client.Check(context.Background(), retry)
	if err != nil || cached.Outcome != OutcomeMatch || cached.BreachCount != 17 || calls.Load() != 2 || cached.CheckedAt != result.CheckedAt || cached.ProviderValidUntil != result.ProviderValidUntil {
		t.Fatal("complete retry did not establish independently reusable provider evidence", err)
	}
	if err := request.Candidate.Use(func(raw []byte) error {
		if string(raw) != candidate {
			t.Error("cancelled provider read changed caller-owned candidate bytes")
		}
		return nil
	}); err != nil {
		t.Fatal("cancelled provider read retained candidate custody", err)
	}
}
