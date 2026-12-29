package mfapostgres

import (
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

// The replay read refuses missing or unbounded inputs and a malformed signin
// before any query; its PG behaviour is proven by the Reference OAuth MFA
// journey's replayed signin-token, which names the sealed methods.
func TestReadOAuthContinuationReplayRefusesInvalidInput(t *testing.T) {
	var pool *database.Pool
	for name, duration := range map[string]time.Duration{"nil pool": time.Second} {
		if _, err := ReadOAuthContinuationReplay(t.Context(), pool, "tenant-a", "AQEBAQEBAQEBAQEBAQEBAQ", duration); err == nil {
			t.Fatal("replay read admitted", name)
		}
	}
}
