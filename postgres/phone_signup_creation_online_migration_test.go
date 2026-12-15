package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPhoneSignupCreationOnlineMigrationPreservesLegacySQL(t *testing.T) {
	// Raw UpSQL from the legacy migration published at b8c4c13e.
	const published = "eea3308a088acda6cbe01f5ae3546eb3abebb43bee183f2cb02c5a8d0f95c0ed"
	digest := sha256.Sum256([]byte(phoneSignupCreationSchemaSQL))
	if hex.EncodeToString(digest[:]) != published {
		t.Fatal("online migration changed published legacy SQL")
	}
}

func TestPhoneSignupCreationOnlineMigrationPreservesHistory(t *testing.T) {
	base := PasskeyRegistrationMigrationSource{Base: PasswordSignupAcceptanceMigrationSource{
		Base: PasswordRegistrationMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PhoneSignupCreationOnlineMigrationSource{Base: base, Version: 13, ValidationVersion: 14}
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != len(before)+2 {
		t.Fatalf("online upgrade must append installation and validation: got %d migrations, want %d", len(history), len(before)+2)
	}
	for index, old := range before {
		got := history[index]
		if got.Version() != old.Version() || got.Name() != old.Name() || got.Checksum() != old.Checksum() ||
			got.UpSQL() != old.UpSQL() || got.DownSQL() != old.DownSQL() || got.TransactionMode() != old.TransactionMode() {
			t.Fatalf("online upgrade rewrote installed history at version %d", old.Version())
		}
	}
	for index, version := range []migrations.Version{13, 14} {
		step := history[len(before)+index]
		if step.Version() != version || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatalf("online step %d must be independently versioned, transactional and forward-only", version)
		}
	}
}

func TestPhoneSignupCreationOnlineMigrationRejectsInvalidVersions(t *testing.T) {
	base := PasskeyRegistrationMigrationSource{Base: PasswordSignupAcceptanceMigrationSource{
		Base: PasswordRegistrationMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	for name, source := range map[string]PhoneSignupCreationOnlineMigrationSource{
		"zero":                {},
		"missing-base":        {Version: 13, ValidationVersion: 14},
		"missing-install":     {Base: base, ValidationVersion: 14},
		"missing-validation":  {Base: base, Version: 13},
		"overlapping-base":    {Base: base, Version: 12, ValidationVersion: 14},
		"same-version":        {Base: base, Version: 13, ValidationVersion: 13},
		"reversed-version":    {Base: base, Version: 14, ValidationVersion: 13},
		"install-overflow":    {Base: base, Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxInt64) + 2},
		"validation-overflow": {Base: base, Version: 13, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if history, err := source.Load(t.Context()); err == nil || len(history) != 0 {
				t.Fatal("invalid online migration emitted executable history", err)
			}
		})
	}
	source := PhoneSignupCreationOnlineMigrationSource{Base: base, Version: 13, ValidationVersion: 14}
	if _, err := source.Load(nil); err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); err != context.Canceled {
		t.Fatal("cancellation lost", err)
	}
}
