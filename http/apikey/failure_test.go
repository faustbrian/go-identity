package apikeyhttp

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/apikey"
)

// A purged command's exact retry reaches every route as a definite final 410,
// wrapped or not, while an unknown error stays a retryable 503.
func TestFailureMapsTheRetryHorizonAsFinal(t *testing.T) {
	for name, err := range map[string]error{
		"bare":    apikey.ErrRetryHorizonExpired,
		"wrapped": fmt.Errorf("route: %w", apikey.ErrRetryHorizonExpired),
	} {
		if got := failureOf(err); got.status != 410 || got.code != "retry_horizon_expired" || got.retry != 0 {
			t.Fatal("the retry horizon was not a final 410", name, got.status, got.code)
		}
	}
	if got := failureOf(fmt.Errorf("unknown")); got.status != 503 || got.code != "unavailable" {
		t.Fatal("an unknown error stopped being a retryable 503", got.status, got.code)
	}
}

// Every route that can answer a purged retry declares the final 410 and its
// code in the published document.
func TestWireDocumentsDeclareTheRetryHorizon(t *testing.T) {
	documents := map[string][]byte{
		"delete-expired": deleteExpiredWire("").Definition,
		"verify":         verificationWire().Definition,
	}
	for _, action := range []string{"create", "rotate", "delete", "update"} {
		documents[action] = operationWire(action, false, false).Definition
	}
	for name, definition := range documents {
		var parsed struct {
			Responses map[string]json.RawMessage `json:"responses"`
		}
		if err := json.Unmarshal(definition, &parsed); err != nil {
			t.Fatal(name, err)
		}
		gone, ok := parsed.Responses["410"]
		if !ok || !strings.Contains(string(gone), "retry_horizon_expired") {
			t.Fatal("a route that can answer a purged retry does not declare 410 retry_horizon_expired", name)
		}
	}
}
