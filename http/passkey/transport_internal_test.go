package passkeyhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// Native errors map to one closed public class each, and only a parseable
// native command ID is ever exposed with an outcome.
func TestDomainFailureMapsEveryNativeClass(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw")
	for name, tc := range map[string]struct {
		err     error
		status  int
		code    string
		command identity.CommandID
		outcome string
		retry   time.Duration
	}{
		"unknown":             {identity.UnknownCommitError{CommandID: id}, 503, "unknown", id, "unknown", 0},
		"not committed":       {identity.NotCommittedError{CommandID: id}, 503, "not_committed", id, "not_committed", 0},
		"denied":              {identity.ForbiddenError{}, 403, "denied", "", "", 0},
		"invalid":             {identity.InvalidInputError{Field: "x"}, 400, "invalid_request", "", "", 0},
		"transport invalid":   {identityhttp.ErrInvalidInput, 400, "invalid_request", "", "", 0},
		"conflict":            {identity.ConflictError{CommandID: id}, 409, "conflict", id, "conflict", 0},
		"anonymous conflict":  {identity.ConflictError{}, 409, "conflict", "", "conflict", 0},
		"in progress":         {identity.InProgressError{CommandID: id, RetryAfter: 2 * time.Second}, 409, "in_progress", id, "in_progress", 2 * time.Second},
		"unknown unparseable": {identity.UnknownCommitError{CommandID: "bad"}, 0, "", "", "", 0},
		"other":               {errors.New("synthetic"), 0, "", "", "", 0},
	} {
		got := domainFailure(tc.err)
		var f failure
		if tc.status == 0 {
			if !errors.Is(got, identityhttp.ErrUnavailable) {
				t.Fatal("an unmapped native error was exposed", name, got)
			}
			continue
		}
		if !errors.As(got, &f) || f.status != tc.status || f.code != tc.code || f.commandID != tc.command || f.outcome != tc.outcome || f.retry != tc.retry {
			t.Fatal("a native error mapped to the wrong class", name, got)
		}
		if f.Error() != "passkeyhttp: "+tc.code {
			t.Fatal("a failure described itself wrongly", name, f.Error())
		}
	}
}

// A 405 names the allowed method, POST by default; a retry bound is clamped
// to at least a second; every body is one closed JSON error.
func TestRejectWritesOnlyTheClosedFailure(t *testing.T) {
	w := httptest.NewRecorder()
	reject(w, nil, failure{status: 405, code: "method_not_allowed"})
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
		t.Fatal("a 405 lost its default Allow", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	reject(w, nil, failure{status: 429, code: "rate_limited", retry: time.Millisecond})
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Fatal("a retry bound was not clamped to a second", w.Header())
	}
	w = httptest.NewRecorder()
	reject(w, nil, failure{status: 429, code: "rate_limited", retry: 3 * time.Hour})
	if w.Header().Get("Retry-After") != "3600" {
		t.Fatal("a retry bound was not capped at an hour", w.Header())
	}
	w = httptest.NewRecorder()
	writeJSON(w, 200, map[string]any{"bad": func() {}})
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"error":"unavailable"}` {
		t.Fatal("an unencodable body was not replaced", w.Code, w.Body.String())
	}
}

// The bounded writer defaults to 200 and refuses to grow past its bound.
func TestBoundedResponseRefusesOverflow(t *testing.T) {
	b := &boundedResponse{header: make(http.Header)}
	if n, err := b.Write([]byte("x")); n != 1 || err != nil || b.status != 200 {
		t.Fatal("a first write did not default to 200", n, err, b.status)
	}
	if n, err := b.Write(make([]byte, 300001)); n != 0 || !errors.Is(err, identityhttp.ErrUnavailable) || !b.overflow {
		t.Fatal("an overflowing write was accepted", n, err)
	}
	if safeDelivery(func() bool { panic("synthetic") }) {
		t.Fatal("a panicking validity check admitted delivery")
	}
	if !safeDelivery(func() bool { return true }) {
		t.Fatal("a passing validity check refused delivery")
	}
	var absent *protectedPipeline
	if h, err := absent.WithOperationMiddleware(nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an absent pipeline accepted middleware", err)
	}
	if h, err := (&protectedPipeline{}).WithOperationMiddleware(nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an empty pipeline accepted middleware", err)
	}
}

// Each body rule refuses its own invalid field for its operation.
func TestDecodeBodyRefusesEveryInvalidField(t *testing.T) {
	if _, err := decodeBody("update", nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an absent body was decoded", err)
	}
	for name, tc := range map[string]struct{ operation, wire string }{
		"update without proof":     {"update", `{"referenceID":"AAAAAAAAAAAAAAAAAAAAAg","expectedVersion":1,"name":"Key"}`},
		"update without reference": {"update", `{"proofID":"AAAAAAAAAAAAAAAAAAAAAQ","expectedVersion":1,"name":"Key"}`},
		"signup without flow":      {"register-options", `{"mode":"signup"}`},
		"signup with invalid flow": {"register-options", `{"mode":"signup","flowID":"bad flow"}`},
		"enrollment bad ceremony":  {"register-options", `{"mode":"session","phase":"registration","ceremonyID":"bad","response":{}}`},
		"enrollment bad response":  {"register-options", `{"mode":"session","phase":"registration","ceremonyID":"AAAAAAAAAAAAAAAAAAAAAQ","response":[]}`},
		"signin with invalid flow": {"signin-options", `{"mode":"discoverable","flowID":"bad flow"}`},
		"unknown operation":        {"other", `{}`},
	} {
		if _, err := decodeBody(tc.operation, bodyFields(t, tc.wire)); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an invalid body was decoded", name, err)
		}
	}
}
