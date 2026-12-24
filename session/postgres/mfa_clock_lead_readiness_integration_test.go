//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// TestMFAClockLeadReadinessRefusesOAuthMFAAfterTheLeadPostgres installs OAuth
// MFA again after the clock lead, the state no supported history reaches, and
// requires OAuth MFA readiness to refuse it with ErrMFAClockLeadReplaced.
func TestMFAClockLeadReadinessRefusesOAuthMFAAfterTheLeadPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installClockLeadHistory(t, ctx, pool, append(clockLeadBase(), clockLeadOAuth(), MFAClockLeadMigrationSource{Schema: clockLeadSchema, Version: 100}))
	seedClockLeadSession(t, ctx, pool)
	if err := RequireOAuthMFASessionSchema(ctx, pool, clockLeadSchema); err != nil {
		t.Fatal("clock-lead pair refused", err)
	}
	installClockLeadHistory(t, ctx, pool, []migrations.Source{OAuthMFAMigrationSource{Schema: clockLeadSchema, Version: 200, ValidationVersion: 201}})
	if _, renamed := clockLeadConstraints(t, ctx, pool)[oauthMFARecordConstraint]; !renamed {
		t.Fatal("the OAuth MFA rerun did not reproduce the replaced pair", constraintNames(clockLeadConstraints(t, ctx, pool)))
	}
	err := RequireOAuthMFASessionSchema(ctx, pool, clockLeadSchema)
	if !errors.Is(err, ErrMFAClockLeadReplaced) || !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("readiness accepted the replaced clock-lead pair", err)
	}
	t.Logf("refused: %v", err)
}
