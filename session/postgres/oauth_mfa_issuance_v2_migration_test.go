package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOAuthMFAIssuanceV2MigrationStages(t *testing.T) {
	source := OAuthMFAIssuanceV2MigrationSource{Schema: "session_store", Version: 90, ValidationVersion: 95, CutoverVersion: 96}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 3 || history[0].Version() != 90 || history[1].Version() != 95 || history[2].Version() != 96 {
		t.Fatal("missing separate forward stages", err)
	}
	for _, step := range history {
		if step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || strings.Contains(step.UpSQL(), "@") || !strings.Contains(step.UpSQL(), "lock_timeout='2s'") || !strings.Contains(step.Name(), "_v2_") {
			t.Fatal("unresolved, unbounded, destructive or v1-named migration", step.Name())
		}
	}
	expand, validate, cutover := history[0].UpSQL(), history[1].UpSQL(), history[2].UpSQL()
	if !strings.Contains(expand, "NOT VALID") || !strings.Contains(expand, "COMMENT ON CONSTRAINT session_issuances_purpose_oauth_mfa_v2") || strings.Contains(expand, "VALIDATE CONSTRAINT") || strings.Contains(expand, "DROP CONSTRAINT") ||
		!strings.Contains(validate, "VALIDATE CONSTRAINT session_issuances_purpose_oauth_mfa_v2") || strings.Contains(validate, "DROP CONSTRAINT") ||
		!strings.Contains(cutover, "DROP CONSTRAINT") || !strings.Contains(cutover, "identity.oauth-mfa-issuance.v2:") {
		t.Fatal("expansion validated, dropped or did not record its predecessor, or cutover is unbound")
	}
	for _, purpose := range []string{"identity.mfa.totp-verify", "identity.mfa.otp-verify", "identity.mfa.recovery-use", "identity.mfa.security-key-assert-verify", "identity.oauth.callback"} {
		if !strings.Contains(expand, purpose) {
			t.Fatal("expansion lost a purpose", purpose)
		}
	}
	for _, change := range []func(*OAuthMFAIssuanceV2MigrationSource){
		func(s *OAuthMFAIssuanceV2MigrationSource) { s.Schema = "public" },
		func(s *OAuthMFAIssuanceV2MigrationSource) { s.Version = 0 },
		func(s *OAuthMFAIssuanceV2MigrationSource) { s.ValidationVersion = s.Version },
		func(s *OAuthMFAIssuanceV2MigrationSource) { s.CutoverVersion = s.ValidationVersion },
	} {
		invalid := source
		change(&invalid)
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid source admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation lost", err)
	}
}
