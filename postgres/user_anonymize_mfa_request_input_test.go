package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeMFARequestInputMigration(t *testing.T) {
	history, err := (UserAnonymizeMFARequestInputMigrationSource{Version: 33, ValidationVersion: 34}).Load(t.Context())
	if err != nil || len(history) != 2 || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT identity_mfa_preparation_retirement_shape") {
		t.Fatal("load MFA request input disposition", err)
	}
	sql := history[0].UpSQL()
	for _, required := range []string{
		"SET LOCAL lock_timeout='2s';",
		"LOCK TABLE identity.identity_command_id_claims,identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;",
		"OLD.actor_kind='user' AND OLD.method='POST' AND OLD.route_id IN (",
		"a.user_id=OLD.actor_id",
		"c.state IN ('committed','aborted')",
		"m.consumer_id='identity/mfa'",
		"AND OLD.route_id NOT IN (''identity.mfa.enable''",
		"FOR EACH ROW WHEN (OLD.route_id IN ('identity.mfa.enable'",
		"ADD COLUMN mfa_preparation_retired_by bytea",
		"k.mfa_preparation_retired_by=NEW.request_preparation_erased_by",
		"mfa_preparation_retirement_requires_erasure AFTER INSERT",
		"DEFERRABLE INITIALLY DEFERRED",
		"NOT EXISTS (SELECT 1 FROM identity.commands j",
	} {
		if !strings.Contains(sql, required) {
			t.Error("MFA request input disposition lost an invariant:", required)
		}
	}
	for _, route := range UserAnonymizeMFARequestInputRoutes() {
		if !strings.Contains(userAnonymizeMFARequestInputRoutesSQL, "'"+route+"'") || !strings.Contains(mfaRequestInputRoutesQuotedSQL, "''"+route+"''") {
			t.Error("route lists disagree:", route)
		}
	}
	if strings.Count(userAnonymizeMFARequestInputRoutesSQL, "'")/2 != len(UserAnonymizeMFARequestInputRoutes()) {
		t.Error("the SQL route list has an extra route")
	}
	if strings.Contains(sql, "preparation_ciphertext=") || strings.Contains(sql, "identity.commands SET") {
		t.Fatal("input disposition must not touch command preparation")
	}
	if got, err := (UserAnonymizeMFARequestInputMigrationSource{Version: 33, ValidationVersion: 33}).Load(t.Context()); err == nil || got != nil {
		t.Fatal("validation before expansion produced history")
	}
	if got, err := (UserAnonymizeMFARequestInputMigrationSource{}).Load(t.Context()); err == nil || got != nil {
		t.Fatal("a zero version produced history")
	}
}

func TestUserAnonymizeMFARequestInputErasureRefusesBeforeStorage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	selection := signupMaterialSelection()
	selection.ID = "identity/mfa"
	command, _ := identity.NewCommandID()
	foreign := selection
	foreign.ID = "identity/password"
	for name, call := range map[string]func() error{
		"unbounded": func() error {
			_, err := StageUserAnonymizeMFARequestInputErasure(context.Background(), &signupMaterialObservationTx{}, signupMaterialScope(), "identity.mfa.otp-send", command, selection)
			return err
		},
		"foreign consumer": func() error {
			_, err := StageUserAnonymizeMFARequestInputErasure(ctx, &signupMaterialObservationTx{}, signupMaterialScope(), "identity.mfa.otp-send", command, foreign)
			return err
		},
		"foreign route": func() error {
			_, err := StageUserAnonymizeMFARequestInputErasure(ctx, &signupMaterialObservationTx{}, signupMaterialScope(), "identity.password.set", command, selection)
			return err
		},
		"malformed command": func() error {
			_, err := StageUserAnonymizeMFARequestInputErasure(ctx, &signupMaterialObservationTx{}, signupMaterialScope(), "identity.mfa.otp-send", "bad", selection)
			return err
		},
	} {
		if _, ok := call().(identity.InvalidInputError); !ok {
			t.Error(name, "was not refused as invalid input")
		}
	}
}
