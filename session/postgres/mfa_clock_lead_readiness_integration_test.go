//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// TestMFAClockLeadReadinessRefusesAReplacedPairPostgres renames the clock-lead
// pair back to the OAuth MFA names, the state a second OAuth MFA install would
// leave if it could run, and requires both readiness checks to refuse it with
// ErrMFAClockLeadReplaced.
func TestMFAClockLeadReadinessRefusesAReplacedPairPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installClockLeadHistory(t, ctx, pool, append(clockLeadBase(), clockLeadOAuth(), MFAClockLeadMigrationSource{Schema: clockLeadSchema, Version: 100}))
	seedClockLeadSession(t, ctx, pool)
	for _, check := range []func() error{
		func() error { return RequireOAuthMFASessionSchema(ctx, pool, clockLeadSchema) },
		func() error { return RequireMFAClockLeadSessionSchema(ctx, pool, clockLeadSchema) },
	} {
		if err := check(); err != nil {
			t.Fatal("clock-lead pair refused", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE clock_lead_sessions.sessions RENAME CONSTRAINT session_record_binding_clock_lead_v1 TO session_record_binding_oauth_mfa_v1;
ALTER TABLE clock_lead_sessions.sessions RENAME CONSTRAINT session_credential_continuation_clock_lead_v1 TO session_credential_continuation_oauth_mfa_v1;
ALTER TABLE clock_lead_sessions.sessions DROP CONSTRAINT session_record_binding_clock_lead_guard_v1`); err != nil {
		t.Fatal(err)
	}
	for _, check := range []func() error{
		func() error { return RequireOAuthMFASessionSchema(ctx, pool, clockLeadSchema) },
		func() error { return RequireMFAClockLeadSessionSchema(ctx, pool, clockLeadSchema) },
	} {
		err := check()
		if !errors.Is(err, ErrMFAClockLeadReplaced) || !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("readiness accepted the replaced clock-lead pair", err)
		}
		t.Logf("refused: %v", err)
	}
}

// TestMFAClockLeadReadinessReportsAStoppedMigrationPostgres stops the clock
// lead after its validate stage and requires both readiness checks to report
// ErrMFAClockLeadIncomplete, not ErrMFAClockLeadReplaced.
func TestMFAClockLeadReadinessReportsAStoppedMigrationPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	installClockLeadHistory(t, ctx, pool, append(clockLeadBase(), clockLeadOAuth()))
	seedClockLeadSession(t, ctx, pool)
	steps, err := (MFAClockLeadMigrationSource{Schema: clockLeadSchema, Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps[:2] {
		runClockLeadStep(t, ctx, pool, step)
	}
	for _, check := range []func() error{
		func() error { return RequireOAuthMFASessionSchema(ctx, pool, clockLeadSchema) },
		func() error { return RequireMFAClockLeadSessionSchema(ctx, pool, clockLeadSchema) },
	} {
		err := check()
		if !errors.Is(err, ErrMFAClockLeadIncomplete) || errors.Is(err, ErrMFAClockLeadReplaced) || !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("readiness did not report the stopped migration", err)
		}
		t.Logf("refused: %v", err)
	}
	runClockLeadStep(t, ctx, pool, steps[2])
	if err := RequireMFAClockLeadSessionSchema(ctx, pool, clockLeadSchema); err != nil {
		t.Fatal("finished migration refused", err)
	}
}
