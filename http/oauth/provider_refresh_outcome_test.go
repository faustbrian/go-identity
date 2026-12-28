package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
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
		wantStatus  int
		wantCode    string
		wantCommand identity.CommandID
	}{
		{"unknown while session is current", identity.UnknownCommitError{CommandID: id}, true, http.StatusAccepted, "unknown", id},
		{"unknown beside an outage", errors.Join(identity.UnavailableError{}, identity.UnknownCommitError{CommandID: id}), true, http.StatusAccepted, "unknown", id},
		{"unknown beside a denial", errors.Join(identity.ForbiddenError{}, identity.UnknownCommitError{CommandID: id}), true, http.StatusForbidden, "denied", ""},
		{"unknown after session expiry", identity.UnknownCommitError{CommandID: id}, false, http.StatusServiceUnavailable, "unavailable", ""},
		{"known success after deadline", nil, true, http.StatusServiceUnavailable, "unavailable", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			err := providerRefreshOutcomeError(test.native, context.DeadlineExceeded, test.current)
			rejectProviderRefresh(response, nil, err)
			var body refreshErrorResponse
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != test.wantStatus ||
				body.Error != test.wantCode || body.CommandID != test.wantCommand {
				t.Fatalf("deadline response: status=%d outcome=%q", response.Code, body.Error)
			}
		})
	}
}
