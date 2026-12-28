//go:build integration

package mfapostgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The continuation-origin predicate the completion fences share admits a
// committed non-OAuth origin, and an identity/oauth signin only when it ended
// through the refusal terminal with its sealed output retained at its
// generation. A committed OAuth signin, an aborted non-OAuth origin and an
// OAuth origin in any other state are refused.
func TestContinuationOriginLivePredicatePostgres(t *testing.T) {
	dsn := os.Getenv("IDENTITY_MFA_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test cluster required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("owned fixture cluster unavailable")
	}
	defer conn.Close(context.Background())
	const oauth, password = "identity.oauth.callback", "identity.password.signin"
	for _, tc := range []struct {
		name, purpose, state, class string
		ciphertext                  bool
		ciphertextGeneration, gen   int
		admitted                    bool
	}{
		{"committed password origin", password, "committed", "committed", false, 0, 1, true},
		{"committed OAuth origin", oauth, "committed", "committed", false, 0, 1, false},
		{"OAuth refusal with retained output", oauth, "aborted", "denied", true, 1, 1, true},
		{"OAuth refusal without retained output", oauth, "aborted", "denied", false, 0, 1, false},
		{"OAuth refusal with output of another generation", oauth, "aborted", "denied", true, 1, 2, false},
		{"OAuth origin aborted another way", oauth, "aborted", "failed", true, 1, 1, false},
		{"OAuth origin in flight", oauth, "in_progress", "", true, 1, 1, false},
		{"aborted non-OAuth origin with output", password, "aborted", "denied", true, 1, 1, false},
	} {
		var ciphertext any
		if tc.ciphertext {
			ciphertext = []byte{1}
		}
		var class any
		if tc.class != "" {
			class = tc.class
		}
		var admitted bool
		err := conn.QueryRow(ctx, `SELECT `+continuationOriginLiveSQL+` FROM
 (SELECT $1::text AS origin_purpose) c,
 (SELECT $2::text AS state,$3::text AS terminal_class,$4::bytea AS preparation_ciphertext,$5::numeric AS preparation_ciphertext_generation,$6::numeric AS generation) j`,
			tc.purpose, tc.state, class, ciphertext, tc.ciphertextGeneration, tc.gen).Scan(&admitted)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if admitted != tc.admitted {
			t.Fatal(tc.name, "admitted", admitted)
		}
	}
}
