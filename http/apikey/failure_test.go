package apikeyhttp

import (
	"fmt"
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
