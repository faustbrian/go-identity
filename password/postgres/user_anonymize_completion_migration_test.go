package passwordpostgres

import (
	"context"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeCompletionMigration(t *testing.T) {
	history, err := (UserAnonymizeCompletionMigrationSource{Version: 520}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("load the Password acknowledgement migration", err)
	}
	step := history[0]
	if step.Version() != 520 || step.Name() != "identity_password_user_anonymize_acknowledgements" ||
		step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("migration lost its allocated identity or forward-only contract")
	}
	for _, required := range []string{
		"SET LOCAL lock_timeout = '5s';",
		"CREATE TABLE identity_password.user_anonymize_acknowledgements",
		"CHECK(consumer_id='identity/password')",
		"PRIMARY KEY(tenant_id,cascade_id,generation)",
		"FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)",
		"BEFORE UPDATE OR DELETE ON identity_password.user_anonymize_acknowledgements FOR EACH ROW",
		"USING ERRCODE='23514', CONSTRAINT='user_anonymize_acknowledgement_guard'",
	} {
		if !strings.Contains(step.UpSQL(), required) {
			t.Error("migration lost an acknowledgement invariant:", required)
		}
	}
	for _, unrelated := range []string{"user_id", "credential", "ALTER TABLE", "SECURITY DEFINER", "CASCADE", "CREATE INDEX"} {
		if strings.Contains(step.UpSQL(), unrelated) {
			t.Error("acknowledgement migration acquired unrelated storage or authority:", unrelated)
		}
	}
}

func TestUserAnonymizeCompletionMigrationRejectsInvalidInput(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		if history, err := (UserAnonymizeCompletionMigrationSource{Version: version}).Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid version produced history", version)
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (UserAnonymizeCompletionMigrationSource{Version: 520}).Load(canceled); err == nil || history != nil {
		t.Fatal("canceled load produced history")
	}
}

func TestNewAnonymizedPasswordCompletionRejectsIncompleteConfiguration(t *testing.T) {
	if _, err := NewAnonymizedPasswordCompletion(nil, PasswordAnonymizationCompletionConfiguration{}); err == nil {
		t.Fatal("zero configuration was accepted")
	}
}
