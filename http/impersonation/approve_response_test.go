package impersonationhttp_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestApproveCannotBypassSharedAuthenticatedActorAdmission(t *testing.T) {
	for _, tc := range []struct {
		name               string
		attempts           int
		actor              identity.UserID
		retry              time.Duration
		err                error
		status, quotaCalls int
		wantRetry          string
	}{
		{"missing", 0, "independent-admin", 0, nil, 503, 0, ""},
		{"repeated", 2, "independent-admin", 0, nil, 503, 1, ""},
		{"invalid-actor", 1, "bad actor", 0, nil, 503, 0, ""},
		{"audited-limit", 1, "independent-admin", 7 * time.Second, identityhttp.ErrRateLimited, 429, 1, "7"},
		{"missing-hint", 1, "independent-admin", 0, identityhttp.ErrRateLimited, 503, 1, ""},
		{"fractional-hint", 1, "independent-admin", 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, 1, ""},
		{"oversized-hint", 1, "independent-admin", 61 * time.Second, identityhttp.ErrRateLimited, 503, 1, ""},
		{"success-hint", 1, "independent-admin", time.Second, nil, 503, 1, ""},
		{"unavailable", 1, "independent-admin", 0, errors.New("private backend diagnostic"), 503, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rate := approveFixture(t)
			p.admissionCalls, p.actor, p.ignoreAdmissionErr = tc.attempts, tc.actor, true
			rate.retry, rate.err = tc.retry, tc.err
			w := serveApprove(t, approveHandler(t, p, rate, 2), approveHTTP(approveBody))
			if w.Code != tc.status || rate.calls != tc.quotaCalls || w.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatal("Approve bypassed, repeated, or misreported admission", w.Code, rate.calls)
			}
			assertRequestWithheld(t, w.Body.Bytes(), "none", "")
		})
	}
}

func TestApproveResponseRequiresExactOriginalNativeDecision(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandResult){
		"missing-feature": func(r *identity.CommandResult) { r.Feature = nil },
		"missing-audit":   func(r *identity.CommandResult) { r.AuditEventID = "" },
		"foreign-tenant":  func(r *identity.CommandResult) { r.Binding.TenantID = "tenant-other" },
		"foreign-actor":   func(r *identity.CommandResult) { r.Binding.ActorID = "another-admin" },
		"non-user":        func(r *identity.CommandResult) { r.Binding.ActorKind = authorization.SubjectServiceAccount },
		"self-target":     func(r *identity.CommandResult) { r.Binding.UserID = identity.UserID(r.Binding.ActorID) },
		"foreign-grant":   func(r *identity.CommandResult) { r.Binding.RecordID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"command-is-grant": func(r *identity.CommandResult) {
			r.Binding.CommandID = startGrantID
			r.Binding.CorrelationID = startGrantID
		},
		"invalid-command":   func(r *identity.CommandResult) { r.Binding.CommandID = "invalid" },
		"wrong-correlation": func(r *identity.CommandResult) { r.Binding.CorrelationID = startGrantID },
		"wrong-operation":   func(r *identity.CommandResult) { r.Binding.OperationID = "identity.impersonation.deny" },
		"wrong-schema":      func(r *identity.CommandResult) { r.Binding.SchemaID = "impersonation-deny" },
		"wrong-feature":     func(r *identity.CommandResult) { r.Feature.Operation.OperationID = "identity.impersonation.deny" },
		"wrong-predecessor": func(r *identity.CommandResult) { r.Feature.BeforeVersion, r.Feature.AfterVersion = 2, 3 },
		"wrong-successor":   func(r *identity.CommandResult) { r.Feature.AfterVersion = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			p, rate := approveFixture(t)
			p.changeReceipt = change
			w := serveApprove(t, approveHandler(t, p, rate, 2), approveHTTP(approveBody))
			if w.Code != http.StatusServiceUnavailable {
				t.Fatal("mismatched approval receipt became usable", w.Code)
			}
			assertRequestWithheld(t, w.Body.Bytes(), "none", "")
		})
	}
}

func TestApproveWithholdsGrantForErrorsAndUncertainOutcomes(t *testing.T) {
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
			p, rate := approveFixture(t)
			p.outcome, p.err = tc.outcome, tc.err
			w := serveApprove(t, approveHandler(t, p, rate, 2), approveHTTP(approveBody))
			if w.Code != tc.status {
				t.Fatal("Approve promoted failed or uncertain decision", w.Code)
			}
			assertRequestWithheld(t, w.Body.Bytes(), tc.publicOutcome, startCommandID)
		})
	}
	p, rate := approveFixture(t)
	p.outcome, p.err = identity.CommitOutcomeUnknown, identity.UnavailableError{}
	p.changeReceipt = func(r *identity.CommandResult) { r.Binding.RecordID = "AwMDAwMDAwMDAwMDAwMDAw" }
	w := serveApprove(t, approveHandler(t, p, rate, 2), approveHTTP(approveBody))
	assertRequestWithheld(t, w.Body.Bytes(), "none", "")
}

func TestApproveCancellationWithholdsGrantAndPreservesValidatedCommit(t *testing.T) {
	p, rate := approveFixture(t)
	r := approveHTTP(approveBody)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	p.changeReceipt = func(*identity.CommandResult) { cancel() }
	w := serveApprove(t, approveHandler(t, p, rate, 2), r.WithContext(ctx))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("canceled approval returned a usable grant")
	}
	assertRequestWithheld(t, w.Body.Bytes(), "committed", startCommandID)
}
