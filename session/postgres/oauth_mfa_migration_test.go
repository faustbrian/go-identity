package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOAuthMFAMigrationIsClosedAndOrdered(t *testing.T) {
	ctx := t.Context()
	history, err := (OAuthMFAMigrationSource{Schema: "sessions", Version: 3, ValidationVersion: 4}).Load(ctx)
	if err != nil || len(history) != 2 || history[0].Name() != "identity_session_oauth_mfa_expand" || history[1].Name() != "identity_session_oauth_mfa_validate" || history[0].DownSQL() != "" {
		t.Fatal("OAuth MFA expansion shape changed", err)
	}
	expand := history[0].UpSQL()
	for _, want := range []string{"session_record_binding_oauth_mfa_v1", "session_credential_continuation_oauth_mfa_v1", "''oauth''", "''identity.oauth.mfa-primary''", "''recovery-code''", "''otp''", "''security-key''", "NOT VALID"} {
		if !strings.Contains(expand, want) {
			t.Fatal("expansion lacks", want)
		}
	}
	if strings.Contains(expand, "''identity.password.mfa-primary''") {
		t.Fatal("OAuth branch kept the password primary purpose")
	}
	for _, bad := range []OAuthMFAMigrationSource{{}, {Schema: "sessions", Version: 3}, {Schema: "sessions", Version: 3, ValidationVersion: 3}, {Schema: "bad schema", Version: 3, ValidationVersion: 4}, {Schema: "sessions", Version: 3, ValidationVersion: migrations.Version(^uint64(0))}} {
		if _, err := bad.Load(ctx); err == nil {
			t.Fatal("invalid OAuth MFA migration source accepted", bad)
		}
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := (OAuthMFAMigrationSource{Schema: "sessions", Version: 3, ValidationVersion: 4}).Load(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled migration loaded", err)
	}
	if err := RequireOAuthMFASessionSchema(ctx, nil, "sessions"); err == nil {
		t.Fatal("readiness accepted no pool")
	}
}
