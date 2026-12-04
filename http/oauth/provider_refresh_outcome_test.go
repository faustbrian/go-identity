package oauthhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestProviderRefreshDeadlineRetainsOnlyCurrentUnknownReceipt(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		native      error
		current     bool
		wantCode    string
		wantCommand identity.CommandID
	}{
		{"unknown while session is current", identity.UnknownCommitError{CommandID: id}, true, "unknown", id},
		{"unknown after session expiry", identity.UnknownCommitError{CommandID: id}, false, "unavailable", ""},
		{"known success after deadline", nil, true, "unavailable", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			err := providerRefreshOutcomeError(test.native, context.DeadlineExceeded, test.current)
			rejectProviderRefresh(response, nil, err)
			var body refreshErrorResponse
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusServiceUnavailable ||
				body.Error != test.wantCode || body.CommandID != test.wantCommand {
				t.Fatalf("deadline response: status=%d outcome=%q", response.Code, body.Error)
			}
		})
	}
}
