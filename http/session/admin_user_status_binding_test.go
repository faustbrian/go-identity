package sessionhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// The status routes disclose a command only from the owner's result, and a
// typed outcome error must name that same command and outcome; an error
// alone never supplies one.
func TestAdminUserStatusDisclosesOnlyTheBoundCommand(t *testing.T) {
	const other = "AgICAgICAgICAgICAgICAg"
	for _, tc := range []struct {
		name    string
		outcome identity.CommitOutcome
		err     error
		status  int
		body    string
	}{
		{"matching unknown", identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: adminStatusCommand}, 503, `{"commandID":"` + adminStatusCommand + `","commitOutcome":"unknown","error":"unavailable"}`},
		{"unknown for another command", identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: other}, 503, `{"commitOutcome":"none","error":"unavailable"}`},
		{"unknown error over a conflict result", identity.CommitOutcomeConflict, identity.UnknownCommitError{CommandID: adminStatusCommand}, 503, `{"commitOutcome":"none","error":"unavailable"}`},
		{"matching conflict", identity.CommitOutcomeConflict, identity.ConflictError{CommandID: adminStatusCommand}, 409, `{"commandID":"` + adminStatusCommand + `","commitOutcome":"conflict","error":"conflict"}`},
		{"conflict for another command", identity.CommitOutcomeConflict, identity.ConflictError{CommandID: other}, 409, `{"commitOutcome":"none","error":"conflict"}`},
		{"matching running", identity.CommitOutcomeInProgress, identity.InProgressError{CommandID: adminStatusCommand, RetryAfter: time.Second}, 409, `{"commandID":"` + adminStatusCommand + `","commitOutcome":"in_progress","error":"conflict"}`},
		{"not committed for another command", identity.CommitOutcomeNotCommitted, identity.NotCommittedError{CommandID: other}, 409, `{"commitOutcome":"none","error":"conflict"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, c := adminStatusFixture(t)
			p.err = tc.err
			p.change = func(r *identity.UserStatusResult) {
				r.CommitOutcome, r.User, r.Revocation = tc.outcome, identity.User{}, identity.RevocationOutcome{}
			}
			h, _ := adminStatusHandler(t, c)
			w := serveAdminStatus(t, h, adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason"}`))
			if w.Code != tc.status || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || p.calls != 1 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

// A request cancelled while the owner ran applies the same binding: the
// owner's own error decides before cancellation replaces it.
func TestAdminUserStatusBindsTheCommandAfterCancellation(t *testing.T) {
	const other = "AgICAgICAgICAgICAgICAg"
	for _, tc := range []struct {
		name string
		err  error
		body string
	}{
		{"matching running", identity.InProgressError{CommandID: adminStatusCommand, RetryAfter: time.Second}, `{"commandID":"` + adminStatusCommand + `","commitOutcome":"in_progress","error":"unavailable"}`},
		{"running for another command", identity.InProgressError{CommandID: other, RetryAfter: time.Second}, `{"commitOutcome":"none","error":"unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _, c := adminStatusFixture(t)
			p.err = tc.err
			p.change = func(r *identity.UserStatusResult) {
				r.CommitOutcome, r.User, r.Revocation = identity.CommitOutcomeInProgress, identity.User{}, identity.RevocationOutcome{}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c.Native = cancelAfterStatus{adminStatusPort: p, cancel: cancel}
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			w := httptest.NewRecorder()
			featureHandler(t, f, err).ServeHTTP(w, adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason"}`).WithContext(ctx))
			if w.Code != http.StatusServiceUnavailable || strings.TrimSuffix(w.Body.String(), "\n") != tc.body || p.calls != 1 {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
