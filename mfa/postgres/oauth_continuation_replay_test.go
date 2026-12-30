package mfapostgres

import (
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

// The replay read refuses a missing pool before any query. Its database
// behaviour, including scope mismatches and an erased scope, is proven by
// testOAuthContinuationReplayPostgres.
func TestReadOAuthContinuationReplayRefusesInvalidInput(t *testing.T) {
	var pool *database.Pool
	for name, duration := range map[string]time.Duration{"nil pool": time.Second} {
		if _, err := ReadOAuthContinuationReplay(t.Context(), pool, "tenant-a", "AQEBAQEBAQEBAQEBAQEBAQ", duration); err == nil {
			t.Fatal("replay read admitted", name)
		}
	}
}
