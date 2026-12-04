package oauthserverhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestConsentDeleteHTTPCompletionDoesNotTurnAmbiguityIntoSuccess(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		outcome  identity.CommitOutcome
		deleted  bool
		replayed bool
		err      error
		cancel   bool
		status   int
		code     string
	}{
		{"committed", identity.CommitOutcomeCommitted, true, false, nil, false, http.StatusOK, ""},
		{"original replay", identity.CommitOutcomeCommitted, true, true, nil, false, http.StatusOK, ""},
		{"unknown", identity.CommitOutcomeUnknown, false, false, oauth.ErrUnavailable, false, http.StatusServiceUnavailable, "unknown_completion"},
		{"cancellation", identity.CommitOutcomeCommitted, true, false, nil, true, http.StatusServiceUnavailable, "unknown_completion"},
		{"contradictory owner", identity.CommitOutcomeCommitted, false, false, nil, false, http.StatusServiceUnavailable, "unknown_completion"},
		{"already running", identity.CommitOutcomeInProgress, false, false, nil, false, http.StatusConflict, "in_progress"},
		{"authority denied", identity.CommitOutcomeInvalid, false, false, oauth.ErrAccessDenied, false, http.StatusForbidden, "authorization_denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/v1/oauth-server/consent-delete", nil)
			if tc.cancel {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			w := httptest.NewRecorder()
			writeConsentDeleteResult(w, r, oauth.ConsentDeleteResult{Deleted: tc.deleted,
				Completion: oauth.Completion{Outcome: tc.outcome, CommandID: id, Replayed: tc.replayed}}, tc.err)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("withdrawal did not preserve the expected completion classification", w.Code)
			}
			var shape map[string]json.RawMessage
			if json.Unmarshal(w.Body.Bytes(), &shape) != nil {
				t.Fatal("invalid withdrawal projection")
			}
			if tc.code != "" {
				var code string
				if len(shape) != 1 || json.Unmarshal(shape["error"], &code) != nil || code != tc.code {
					t.Fatal("non-success outcome disclosed withdrawal or command metadata")
				}
				return
			}
			var completion consentDeleteCompletion
			if len(shape) != 2 || string(shape["deleted"]) != "true" || json.Unmarshal(shape["completion"], &completion) != nil ||
				completion != (consentDeleteCompletion{Outcome: "committed", CommandID: id, Replayed: tc.replayed}) {
				t.Fatal("committed withdrawal changed closed native replay metadata")
			}
		})
	}
}
