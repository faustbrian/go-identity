package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeMigrationIsGuardedAndForwardOnly(t *testing.T) {
	for _, bad := range []UserAnonymizeMigrationSource{{}, {Schema: "oauth_rp"}, {Schema: "identity", Version: 1}, {Schema: "Bad", Version: 1}, {Schema: "oauth_rp", Version: migrations.Version(1<<63 - 1)}} {
		if _, err := bad.Load(t.Context()); err == nil {
			t.Fatal("invalid source loaded", bad)
		}
	}
	steps, err := UserAnonymizeMigrationSource{Schema: "oauth_rp", Version: 7}.Load(t.Context())
	if err != nil || len(steps) != 2 || steps[0].Version() != 7 || steps[1].Version() != 8 {
		t.Fatal("unexpected history", err)
	}
	expand, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, want := range []string{`"oauth_rp".token_sets`, `"oauth_rp".unlink_revocations`, "identity.user_anonymize_consumers", "NOT VALID",
		"sha256(OLD.token_ciphertext)", `"oauth_rp".user_anonymize_acknowledgements`, "BEFORE UPDATE OR DELETE"} {
		if !strings.Contains(expand, want) {
			t.Fatal("expansion lacks", want)
		}
	}
	if strings.Contains(expand, "@schema@") || !strings.Contains(validate, "VALIDATE CONSTRAINT token_sets_erasure_check") || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("history is not forward-only with an independent validation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (UserAnonymizeMigrationSource{Schema: "oauth_rp", Version: 7}).Load(ctx); err == nil {
		t.Fatal("a cancelled load succeeded")
	}
}

func TestUserAnonymizationRefusesInvalidScopeWithoutIO(t *testing.T) {
	var s *UserAnonymization
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	valid := kernel.UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: cascade, Generation: 1}
	if _, ok := oauthAnonymizationSource(t.Context(), valid); !ok {
		t.Fatal("refused a valid scope")
	}
	for name, scope := range map[string]kernel.UserAnonymizeCascadeScope{
		"generation": {TenantID: "tenant", UserID: "user", CascadeID: cascade},
		"cascade":    {TenantID: "tenant", UserID: "user", CascadeID: "short", Generation: 1},
		"user":       {TenantID: "tenant", CascadeID: cascade, Generation: 1},
	} {
		if _, ok := oauthAnonymizationSource(t.Context(), scope); ok {
			t.Fatal("accepted an invalid scope", name)
		}
	}
	if _, err := s.Complete(t.Context(), valid); err == nil {
		t.Fatal("a nil consumer completed")
	}
	if _, err := s.Status(t.Context(), valid); err == nil {
		t.Fatal("a nil consumer reported status")
	}
	if got := fmt.Sprintf("%v %+v", &UserAnonymization{}, &UserAnonymization{}); got != "oauth.postgres.UserAnonymization(redacted) oauth.postgres.UserAnonymization(redacted)" {
		t.Fatal("formatting exposed the consumer", got)
	}
}
