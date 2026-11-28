package impersonationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestRequestCannotBypassSharedAuthenticatedActorAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		attempts   int
		actor      identity.UserID
		retry      time.Duration
		err        error
		status     int
		quotaCalls int
		wantRetry  string
	}{
		{"missing-gate", 0, "request-admin", 0, nil, 503, 0, ""},
		{"repeated-gate", 2, "request-admin", 0, nil, 503, 1, ""},
		{"invalid-actor", 1, "bad actor", 0, nil, 503, 0, ""},
		{"empty-actor", 1, "", 0, nil, 503, 0, ""},
		{"audited-limit", 1, "request-admin", 7 * time.Second, identityhttp.ErrRateLimited, 429, 1, "7"},
		{"missing-limit-hint", 1, "request-admin", 0, identityhttp.ErrRateLimited, 503, 1, ""},
		{"fractional-limit-hint", 1, "request-admin", 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, 1, ""},
		{"oversized-limit-hint", 1, "request-admin", 61 * time.Second, identityhttp.ErrRateLimited, 503, 1, ""},
		{"unexpected-success-hint", 1, "request-admin", time.Second, nil, 503, 1, ""},
		{"quota-unavailable", 1, "request-admin", 0, errors.New("private backend diagnostic"), 503, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate := requestFixture(t)
			p.admissionCalls, p.actor, p.ignoreAdmissionErr = tc.attempts, tc.actor, true
			rate.retry, rate.err = tc.retry, tc.err
			w := serveRequest(t, requestHandler(t, p, rate, 2), requestHTTP(requestBody))
			if w.Code != tc.status || rate.calls != tc.quotaCalls || w.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatal("Request bypassed, repeated, or misreported quota admission", w.Code, rate.calls, w.Header().Get("Retry-After"))
			}
			assertRequestWithheld(t, w.Body.Bytes(), "none", "")
		})
	}
}

func TestRequestResponseRequiresExactPendingNativeReceipt(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandResult){
		"missing-feature":   func(r *identity.CommandResult) { r.Feature = nil },
		"missing-audit":     func(r *identity.CommandResult) { r.AuditEventID = "" },
		"foreign-tenant":    func(r *identity.CommandResult) { r.Binding.TenantID = "tenant-other" },
		"foreign-target":    func(r *identity.CommandResult) { r.Binding.UserID = "another-target" },
		"foreign-actor":     func(r *identity.CommandResult) { r.Binding.ActorID = "another-admin" },
		"non-user-actor":    func(r *identity.CommandResult) { r.Binding.ActorKind = authorization.SubjectServiceAccount },
		"self-target":       func(r *identity.CommandResult) { r.Binding.UserID = identity.UserID(r.Binding.ActorID) },
		"different-grant":   func(r *identity.CommandResult) { r.Binding.RecordID = startGrantID },
		"invalid-command":   func(r *identity.CommandResult) { r.Binding.CommandID = "invalid" },
		"wrong-correlation": func(r *identity.CommandResult) { r.Binding.CorrelationID = startGrantID },
		"wrong-operation":   func(r *identity.CommandResult) { r.Binding.OperationID = "identity.impersonation.start" },
		"wrong-schema":      func(r *identity.CommandResult) { r.Binding.SchemaID = "impersonation-start" },
		"wrong-feature":     func(r *identity.CommandResult) { r.Feature.Operation.OperationID = "identity.impersonation.start" },
		"wrong-lifecycle":   func(r *identity.CommandResult) { r.Feature.BeforeVersion, r.Feature.AfterVersion = 1, 2 },
	} {
		t.Run(name, func(t *testing.T) {
			p, rate := requestFixture(t)
			p.changeReceipt = change
			w := serveRequest(t, requestHandler(t, p, rate, 2), requestHTTP(requestBody))
			if w.Code != http.StatusServiceUnavailable || p.calls != 1 || rate.calls != 1 {
				t.Fatal("malformed or mismatched Request receipt became usable", w.Code)
			}
			assertRequestWithheld(t, w.Body.Bytes(), "none", "")
		})
	}
}

func TestRequestWithholdsGrantForErrorsAndUncertainOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name          string
		outcome       identity.CommitOutcome
		err           error
		status        int
		publicOutcome string
	}{
		{"unknown", identity.CommitOutcomeUnknown, identity.UnavailableError{}, 503, "unknown"},
		{"not-committed", identity.CommitOutcomeNotCommitted, nil, 409, "not_committed"},
		{"conflict", identity.CommitOutcomeConflict, nil, 409, "conflict"},
		{"in-progress", identity.CommitOutcomeInProgress, nil, 409, "in_progress"},
		{"committed-with-error", identity.CommitOutcomeCommitted, errors.New("private backend diagnostic"), 503, "committed"},
		{"committed-but-denied", identity.CommitOutcomeCommitted, identity.ForbiddenError{}, 403, "committed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate := requestFixture(t)
			p.outcome, p.err = tc.outcome, tc.err
			w := serveRequest(t, requestHandler(t, p, rate, 2), requestHTTP(requestBody))
			if w.Code != tc.status {
				t.Fatal("Request promoted an unconfirmed or failed result", w.Code)
			}
			assertRequestWithheld(t, w.Body.Bytes(), tc.publicOutcome, startCommandID)
		})
	}
	for _, foreign := range []bool{false, true} {
		p, rate := requestFixture(t)
		p.outcome, p.err = identity.CommitOutcomeUnknown, identity.UnavailableError{}
		if foreign {
			p.changeReceipt = func(r *identity.CommandResult) { r.Binding.UserID = "foreign-target" }
		}
		w := serveRequest(t, requestHandler(t, p, rate, 2), requestHTTP(requestBody))
		if foreign {
			assertRequestWithheld(t, w.Body.Bytes(), "none", "")
		} else {
			assertRequestWithheld(t, w.Body.Bytes(), "unknown", startCommandID)
		}
	}
}

func TestRequestCancellationWithholdsGrantWithoutLosingValidatedCommit(t *testing.T) {
	p, rate := requestFixture(t)
	r := requestHTTP(requestBody)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	p.changeReceipt = func(*identity.CommandResult) { cancel() }
	w := serveRequest(t, requestHandler(t, p, rate, 2), r.WithContext(ctx))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("canceled Request exposed a successful grant")
	}
	assertRequestWithheld(t, w.Body.Bytes(), "committed", startCommandID)
}

func assertRequestWithheld(t testing.TB, body []byte, outcome, command string) {
	t.Helper()
	var fields map[string]json.RawMessage
	var got struct {
		Outcome   string `json:"commitOutcome"`
		CommandID string `json:"commandID"`
		Error     string `json:"error"`
	}
	if json.Unmarshal(body, &fields) != nil || json.Unmarshal(body, &got) != nil || got.Outcome != outcome || got.CommandID != command || got.Error == "" || fields["grant"] != nil {
		t.Fatal("Request failure disclosed grant metadata or unverified correlation", string(body))
	}
	wantFields := 2
	if command != "" {
		wantFields++
	}
	if len(fields) != wantFields {
		t.Fatal("Request failure added data outside its safe outcome", string(body))
	}
}
