package postgres

import (
	"context"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPhoneSignupCreationHistoryPreservesExistingRegistrationHistory(t *testing.T) {
	base := PasskeyRegistrationMigrationSource{Base: PasswordSignupAcceptanceMigrationSource{
		Base: PasswordRegistrationMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PhoneSignupCreationMigrationSource{Base: base, Version: 13}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(before)+1 {
		t.Fatal("phone creation suffix missing", err)
	}
	for index := range before {
		if before[index].Version() != history[index].Version() || before[index].UpSQL() != history[index].UpSQL() || before[index].DownSQL() != history[index].DownSQL() {
			t.Fatal("existing installed history changed")
		}
	}
	if history[len(before)].Version() != 13 || history[len(before)].DownSQL() != "" {
		t.Fatal("phone creation suffix rewrites or downgrades registration")
	}
	for _, invalid := range []PhoneSignupCreationMigrationSource{{}, {Base: base}, {Base: base, Version: 12}, {Base: base, Version: migrations.Version(^uint64(0))}} {
		if _, err := invalid.Load(t.Context()); err == nil {
			t.Fatal("invalid phone creation history accepted")
		}
	}
	if _, err := source.Load(nil); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); err != context.Canceled {
		t.Fatal("cancellation lost", err)
	}
}
