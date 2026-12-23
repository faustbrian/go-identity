//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// testSessionAdmissionAcrossClocks stores sessions stamped on an application
// clock ahead of or behind PostgreSQL and requires each under database time.
// Within identity.MaximumStampLead the session is admitted; beyond it the
// admission is refused.
func testSessionAdmissionAcrossClocks(t *testing.T, ctx context.Context, pool *database.Pool, original session.Session) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		ahead    time.Duration
		admitted bool
	}{
		// Two seconds is far beyond any host-to-database offset or runner
		// delay while staying well inside the bound, so a reverted fix fails.
		{"application 2s ahead", 2 * time.Second, true},
		{"application 100ms behind", -100 * time.Millisecond, true},
		{"application beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			spec, _ := original.Bindings()
			stamp := time.Now().Add(tc.ahead).UTC()
			spec.IssuedAt, spec.LastActivityAt = stamp, stamp
			spec.Authentication.Proof.IssuedAt = stamp.Add(-time.Minute)
			spec.Authentication.Proof.ExpiresAt = stamp.Add(time.Minute)
			expected, err := session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
			payload, expiry, err := encodeRecord(expected)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, `UPDATE session_store.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id='tenant-a' AND session_id='session-a'`, payload, expiry); err != nil {
				t.Fatal(err)
			}
			err = RequireSession(ctx, tx, Config{Schema: "session_store", MaximumDuration: time.Second}, expected)
			if tc.admitted && err != nil {
				t.Fatal("session within the maximum stamp lead was refused", tc.ahead, err)
			}
			if !tc.admitted && !errors.As(err, new(identity.ForbiddenError)) {
				t.Fatal("session beyond the maximum stamp lead was not refused", tc.ahead, err)
			}
		})
	}
}
