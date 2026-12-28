package oauthhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
)

// An unknown unlink outcome is 202 with its original command, declared on the
// wire; a refused proof stays the 403 denial and an outage stays 503.
func TestAccountUnlinkOutcomesMatchTheContract(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		err     error
		status  int
		code    string
		command identity.CommandID
	}{
		{"unknown", identity.UnknownCommitError{CommandID: id}, http.StatusAccepted, "unknown", id},
		{"unknown beside an outage", errors.Join(identity.UnavailableError{}, identity.UnknownCommitError{CommandID: id}), http.StatusAccepted, "unknown", id},
		{"invalid proof", auth.ErrInvalidProof, http.StatusForbidden, "denied", ""},
		{"outage", identity.UnavailableError{}, http.StatusServiceUnavailable, "unavailable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			rejectAccountUnlink(w, nil, tc.err)
			var body refreshErrorResponse
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Code != tc.status || body.Error != tc.code || body.CommandID != tc.command {
				t.Fatal("unlink outcome misclassified", w.Code, w.Body.String())
			}
		})
	}
	var wire map[string]any
	if err := json.Unmarshal(accountUnlinkWire("__Host-session", "https://app.example", false).Definition, &wire); err != nil {
		t.Fatal(err)
	}
	responses := wire["responses"].(map[string]any)
	if _, ok := responses["202"]; !ok {
		t.Fatal("the unlink wire does not declare the unknown 202")
	}
	unavailable, err := json.Marshal(responses["503"])
	if err != nil || strings.Contains(string(unavailable), `"unknown"`) {
		t.Fatal("the unlink 503 still documents an unknown outcome", string(unavailable))
	}
}
