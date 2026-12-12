package mfapostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceRevokeStorageMigrationPreservesOriginalIssuanceHistory(t *testing.T) {
	base := TrustedDeviceIssueMigrationSource{Version: 10}
	prior, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := TrustedDeviceRevokeStorageMigrationSource{
		Base: base, Version: 11, ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14,
	}
	var _ migrations.Source = source
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(prior)+4 {
		t.Fatal("missing separate expansion, validation and concurrent index stages", err)
	}
	for i, old := range prior {
		if history[i].Checksum() != old.Checksum() || history[i].UpSQL() != old.UpSQL() || history[i].DownSQL() != old.DownSQL() || history[i].TransactionMode() != old.TransactionMode() {
			t.Fatal("original issuance history changed")
		}
	}
	for i, name := range []string{
		"identity_mfa_trusted_device_revoke_storage_expand",
		"identity_mfa_trusted_device_revoke_storage_validate",
		"identity_mfa_trusted_device_revoke_storage_active_index",
		"identity_mfa_trusted_device_revoke_storage_tombstone_index",
	} {
		step := history[len(prior)+i]
		mode := migrations.TransactionModeDefault
		if i >= 2 {
			mode = migrations.TransactionModeNone
		}
		if step.Name() != name || step.Version() != migrations.Version(11+i) || step.TransactionMode() != mode || step.DownSQL() != "" {
			t.Fatalf("stage %d is not the allocated forward-only migration", i)
		}
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != len(history) {
		t.Fatal("repeat load changed history", err)
	}
	for i := range history {
		if again[i].Checksum() != history[i].Checksum() {
			t.Fatal("repeat load changed immutable migration identity")
		}
	}
}

func TestTrustedDeviceRevokeStorageMigrationRejectsInvalidHistory(t *testing.T) {
	valid := TrustedDeviceRevokeStorageMigrationSource{
		Base:    TrustedDeviceIssueMigrationSource{Version: 10},
		Version: 11, ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14,
	}
	for name, change := range map[string]func(*TrustedDeviceRevokeStorageMigrationSource){
		"missing base":             func(s *TrustedDeviceRevokeStorageMigrationSource) { s.Base = nil },
		"typed nil base":           func(s *TrustedDeviceRevokeStorageMigrationSource) { s.Base = (*TrustedDeviceIssueMigrationSource)(nil) },
		"missing expansion":        func(s *TrustedDeviceRevokeStorageMigrationSource) { s.Version = 0 },
		"overlapping expansion":    func(s *TrustedDeviceRevokeStorageMigrationSource) { s.Version = 10 },
		"missing validation":       func(s *TrustedDeviceRevokeStorageMigrationSource) { s.ValidationVersion = 0 },
		"overlapping validation":   func(s *TrustedDeviceRevokeStorageMigrationSource) { s.ValidationVersion = 11 },
		"missing active index":     func(s *TrustedDeviceRevokeStorageMigrationSource) { s.ActiveIndexVersion = 0 },
		"overlapping active index": func(s *TrustedDeviceRevokeStorageMigrationSource) { s.ActiveIndexVersion = 12 },
		"missing tombstone index":  func(s *TrustedDeviceRevokeStorageMigrationSource) { s.TombstoneIndexVersion = 0 },
		"overlapping tombstone":    func(s *TrustedDeviceRevokeStorageMigrationSource) { s.TombstoneIndexVersion = 13 },
		"overflow tombstone": func(s *TrustedDeviceRevokeStorageMigrationSource) {
			s.TombstoneIndexVersion = migrations.Version(math.MaxUint64)
		},
		"missing issuance": func(s *TrustedDeviceRevokeStorageMigrationSource) { s.Base = MigrationSource{Version: 10} },
		"empty base":       func(s *TrustedDeviceRevokeStorageMigrationSource) { s.Base = trustedDeviceRevokeStorageHistory{} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			change(&bad)
			if history, err := bad.Load(t.Context()); err == nil || history != nil {
				t.Fatal("invalid storage history admitted")
			}
		})
	}
	if history, err := valid.Load(nil); err == nil || history != nil {
		t.Fatal("nil context admitted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := valid.Load(canceled); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancellation lost", err)
	}
	base, err := valid.Base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, replacement := range []struct {
		name string
		sql  string
		mode migrations.TransactionMode
		down string
	}{
		{"identity_mfa_trusted_device_issuance", "SELECT 1;", migrations.TransactionModeDefault, ""},
		{"identity_mfa_trusted_device_issuance", base[0].UpSQL(), migrations.TransactionModeNone, ""},
		{"identity_mfa_trusted_device_issuance", base[0].UpSQL(), migrations.TransactionModeDefault, "SELECT 1;"},
		{"identity_mfa_trusted_device_revoke_storage_expand", "SELECT 1;", migrations.TransactionModeDefault, ""},
	} {
		step, err := migrations.NewMigration(9, replacement.name, replacement.mode, replacement.sql, replacement.down)
		if err != nil {
			t.Fatal(err)
		}
		bad := valid
		bad.Base = trustedDeviceRevokeStorageHistory{step, base[0]}
		if history, err := bad.Load(t.Context()); err == nil || history != nil {
			t.Fatal("substituted or already-installed storage history admitted")
		}
	}
	for _, history := range []trustedDeviceRevokeStorageHistory{{base[0], base[0]}, {base[0], base[0], base[0]}} {
		bad := valid
		bad.Base = history
		if got, err := bad.Load(t.Context()); err == nil || got != nil {
			t.Fatal("duplicated or unordered issuance history admitted")
		}
	}
}

func TestTrustedDeviceRevokeStorageMigrationSeparatesOwnedAuthorityAndTombstones(t *testing.T) {
	history, err := (TrustedDeviceRevokeStorageMigrationSource{
		Base:    TrustedDeviceIssueMigrationSource{Version: 10},
		Version: 11, ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14,
	}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	expansion := history[1].UpSQL()
	for _, required := range []string{
		"SET LOCAL lock_timeout='5s'",
		"CREATE TABLE identity_mfa.trusted_device_revocation_authorities",
		"PRIMARY KEY(tenant_id,user_id)", "version identity.version NOT NULL",
		"ADD COLUMN revoked_command_id bytea", "ADD COLUMN revoked_purpose text COLLATE \"C\"",
		"ADD COLUMN revoked_at timestamptz", "ADD COLUMN revocation_authority_version identity.version",
		"num_nonnulls(revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)=0",
		"num_nonnulls(revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)=4",
		"state='revoked'", "octet_length(revoked_command_id)=16",
		"revoked_purpose='identity.mfa.trusted-device-revoke'", "isfinite(revoked_at)",
		"FOREIGN KEY(tenant_id,revoked_purpose,revoked_command_id)",
		"REFERENCES identity.commands(tenant_id,purpose,command_id) NOT VALID",
		"CREATE TRIGGER mfa_trusted_device_identity_immutable BEFORE UPDATE",
		"REVOKE ALL ON FUNCTION identity_mfa.trusted_device_identity_immutable_v1() FROM PUBLIC",
	} {
		if !strings.Contains(expansion, required) {
			t.Fatalf("storage expansion lacks %q", required)
		}
	}
	if strings.Count(expansion, " NOT VALID") != 2 {
		t.Fatal("populated trusted-device table checks or command FK are not separately validated")
	}
	for _, forbidden := range []string{" DEFAULT ", "UPDATE identity_mfa.factor_authorities", "ALTER TABLE identity.users", "UPDATE identity_mfa.trusted_devices", "IF NOT EXISTS"} {
		if strings.Contains(expansion, forbidden) {
			t.Fatalf("storage migration adopts, backfills or changes another owner: %q", forbidden)
		}
	}
	validation := history[2].UpSQL()
	for _, constraint := range []string{"mfa_trusted_device_revocation_attribution", "mfa_trusted_device_revocation_command"} {
		if !strings.Contains(validation, "VALIDATE CONSTRAINT "+constraint) {
			t.Fatalf("missing separate validation of %s", constraint)
		}
	}
	for i, required := range []string{
		"CREATE INDEX CONCURRENTLY mfa_trusted_device_active_scope ON identity_mfa.trusted_devices(tenant_id,user_id,device_id) WHERE state='active';",
		"CREATE INDEX CONCURRENTLY mfa_trusted_device_revoked_command_scope ON identity_mfa.trusted_devices(tenant_id,user_id,revoked_command_id,device_id) WHERE state='revoked' AND revoked_command_id IS NOT NULL;",
	} {
		if history[3+i].UpSQL() != required {
			t.Fatalf("concurrent index %d does not bound its exact native scope", i)
		}
	}
}

type trustedDeviceRevokeStorageHistory []migrations.Migration

func (s trustedDeviceRevokeStorageHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), s...), nil
}
