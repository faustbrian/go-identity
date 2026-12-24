package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizePasswordFirstSetInputMigration(t *testing.T) {
	history, err := (UserAnonymizePasswordFirstSetInputMigrationSource{Version: 32}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("load first password input disposition", err)
	}
	sql := history[0].UpSQL()
	for _, required := range []string{
		"SET LOCAL lock_timeout='2s';",
		"LOCK TABLE identity.request_key_mappings IN ACCESS EXCLUSIVE MODE;",
		"OLD.actor_kind='user' AND OLD.method='POST' AND OLD.route_id='identity.password.set'",
		"a.user_id=OLD.actor_id",
		"a.operation='identity.user.anonymize'",
		"m.consumer_id='identity/password'",
		"AND OLD.route_id<>''identity.password.set'')",
		"FOR EACH ROW WHEN (OLD.route_id='identity.password.set')",
	} {
		if !strings.Contains(sql, required) {
			t.Error("first password input disposition lost an invariant:", required)
		}
	}
	if strings.Contains(sql, "preparation_ciphertext=") || strings.Contains(sql, "identity.commands SET") {
		t.Fatal("input disposition must not touch command preparation")
	}
	if got, err := (UserAnonymizePasswordFirstSetInputMigrationSource{}).Load(t.Context()); err == nil || got != nil {
		t.Fatal("a zero version produced history")
	}
}

func TestUserAnonymizePasswordFirstSetInputErasureRefusesBeforeStorage(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	selection := signupMaterialSelection()
	command, _ := identity.NewCommandID()
	foreign := selection
	foreign.ID = "identity/session"
	for name, call := range map[string]func() error{
		"unbounded": func() error {
			_, err := StageUserAnonymizePasswordFirstSetInputErasure(context.Background(), &signupMaterialObservationTx{}, signupMaterialScope(), command, selection)
			return err
		},
		"foreign consumer": func() error {
			_, err := StageUserAnonymizePasswordFirstSetInputErasure(ctx, &signupMaterialObservationTx{}, signupMaterialScope(), command, foreign)
			return err
		},
		"malformed command": func() error {
			_, err := StageUserAnonymizePasswordFirstSetInputErasure(ctx, &signupMaterialObservationTx{}, signupMaterialScope(), "bad", selection)
			return err
		},
	} {
		if _, ok := call().(identity.InvalidInputError); !ok {
			t.Error(name, "was not refused as invalid input")
		}
	}
}
