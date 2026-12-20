package mfapostgres

import (
	"context"
	"strings"
	"testing"
)

func TestOneTapSignupMigrationPreservesInitializationHistory(t *testing.T) {
	base := OAuthSignupMigrationSource{Base: MigrationSource{Version: 1}, Version: 2, ValidationVersion: 3}
	before, err := base.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (OneTapSignupMigrationSource{Base: base, Version: 4, ValidationVersion: 5}).Load(context.Background())
	if err != nil || len(after) != len(before)+2 {
		t.Fatal("load additive One Tap history", err)
	}
	for i := range before {
		if before[i].UpSQL() != after[i].UpSQL() || before[i].Version() != after[i].Version() {
			t.Fatal("changed installed MFA history")
		}
	}
	expand, validate := after[len(before)].UpSQL(), after[len(before)+1].UpSQL()
	for _, purpose := range []string{"identity.password.signup", "identity.magic-link.consume", "identity.username.signup", "identity.passkey.register-verify", "identity.oauth.callback", "identity.oauth.onetap-callback"} {
		if !strings.Contains(expand, "'"+purpose+"'") {
			t.Fatal("lost exact initialization purpose", purpose)
		}
	}
	if !strings.Contains(expand, "NOT VALID") || !strings.Contains(expand, "lock_timeout = '5s'") || !strings.Contains(validate, "VALIDATE CONSTRAINT") || after[len(after)-1].DownSQL() != "" {
		t.Fatal("migration lost bounded forward-only activation")
	}
}
