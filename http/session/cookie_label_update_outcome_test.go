package sessionhttp_test

import (
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// Every non-delivering native outcome keeps its command and commit outcome,
// maps to an exact status and code, and never carries a session, device or
// synchronizer; an in-progress attempt projects its retry hint.
func TestCookieLabelUpdateProjectsEveryNonDeliveringOutcome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome identity.CommitOutcome
		err     error
		retry   time.Duration
		status  int
		commit  string
		code    string
		after   string
	}{
		{"conflict", identity.CommitOutcomeConflict, nil, 0, 409, "conflict", "conflict", ""},
		{"in progress", identity.CommitOutcomeInProgress, nil, 3 * time.Second, 409, "in_progress", "in_progress", "3"},
		{"not committed", identity.CommitOutcomeNotCommitted, nil, 0, 503, "not_committed", "unavailable", ""},
		{"unknown", identity.CommitOutcomeUnknown, nil, 0, 503, "unknown", "unavailable", ""},
		{"committed with owner error", identity.CommitOutcomeCommitted, identity.UnavailableError{}, 0, 503, "committed", "unavailable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c, proof := m38LabelConfig(t)
			command := p.result.CommandID
			p.result = session.CookieUpdateResult{UpdateResult: session.UpdateResult{CommandID: command, CommitOutcome: tc.outcome, RetryAfter: tc.retry, Recovery: p.result.Recovery}}
			p.err = tc.err
			w := m38LabelServe(t, f, proof, m38LabelHandler(t, c), m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"<browser>"}`))
			var got map[string]any
			if json.Unmarshal(w.Body.Bytes(), &got) != nil || w.Code != tc.status || got["commandID"] != string(command) || got["commitOutcome"] != tc.commit ||
				got["error"] != tc.code || got["session"] != nil || got["device"] != nil || w.Header().Get("Retry-After") != tc.after || p.calls != 1 {
				t.Fatalf("status=%d retry=%q body=%s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
			}
		})
	}
}
