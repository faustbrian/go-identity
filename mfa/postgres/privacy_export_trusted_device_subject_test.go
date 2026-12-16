package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func privacyTrustedDeviceSubjectBase() migrations.Source {
	return TrustedDeviceRevokeStorageMigrationSource{
		Base: TrustedDeviceIssueMigrationSource{Version: 10}, Version: 11,
		ValidationVersion: 12, ActiveIndexVersion: 13, TombstoneIndexVersion: 14,
	}
}

func TestPrivacyTrustedDeviceSubjectMigrationPreservesNativeHistory(t *testing.T) {
	base := privacyTrustedDeviceSubjectBase()
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PrivacyExportTrustedDeviceSubjectMigrationSource{Base: base, Version: 15}
	var _ migrations.Source = source
	after, err := source.Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("all-state subject index did not append one stage", err)
	}
	for i, old := range before {
		if old.Version() != after[i].Version() || old.Name() != after[i].Name() || old.Checksum() != after[i].Checksum() || old.TransactionMode() != after[i].TransactionMode() || old.UpSQL() != after[i].UpSQL() || old.DownSQL() != after[i].DownSQL() {
			t.Fatal("original device issuance/revocation history changed", i)
		}
	}
	last := after[len(after)-1]
	if last.Version() != 15 || last.Name() != "identity_mfa_privacy_trusted_device_subject_index" || last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" || last.UpSQL() != `CREATE INDEX CONCURRENTLY mfa_trusted_device_privacy_subject ON identity_mfa.trusted_devices(tenant_id,user_id,device_id);` {
		t.Fatal("retained subject access is not one nonpartial forward-only concurrent stage")
	}
	again, err := source.Load(t.Context())
	if err != nil || again[len(again)-1].Checksum() != last.Checksum() {
		t.Fatal("independent loads changed migration identity", err)
	}
	if _, err := (PrivacyExportTrustedDeviceSubjectMigrationSource{Base: TrustedDeviceIssueMigrationSource{Version: 10}, Version: 11}).Load(t.Context()); err != nil {
		t.Fatal("index requires issuance, not unrelated revocation authority", err)
	}
}

func TestPrivacyTrustedDeviceSubjectMigrationRejectsInvalidHistory(t *testing.T) {
	base, err := privacyTrustedDeviceSubjectBase().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]PrivacyExportTrustedDeviceSubjectMigrationSource{
		"nil base":           {Version: 15},
		"typed nil base":     {Base: (*TrustedDeviceIssueMigrationSource)(nil), Version: 15},
		"zero version":       {Base: privacyTrustedDeviceSubjectBase()},
		"overlap":            {Base: privacyTrustedDeviceSubjectBase(), Version: 14},
		"overflow":           {Base: privacyTrustedDeviceSubjectBase(), Version: migrations.Version(math.MaxUint64)},
		"empty history":      {Base: trustedDeviceRevokeStorageHistory{}, Version: 15},
		"missing issuance":   {Base: MigrationSource{Version: 1}, Version: 15},
		"duplicate issuance": {Base: trustedDeviceRevokeStorageHistory{base[0], base[0]}, Version: 15},
		"unordered":          {Base: trustedDeviceRevokeStorageHistory{base[1], base[0]}, Version: 15},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := bad.Load(t.Context()); err == nil || got != nil {
				t.Fatal("invalid history produced a partial index source")
			}
		})
	}
	valid := PrivacyExportTrustedDeviceSubjectMigrationSource{Base: privacyTrustedDeviceSubjectBase(), Version: 15}
	if got, err := valid.Load(nil); err == nil || got != nil {
		t.Fatal("nil context admitted")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if got, err := valid.Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation lost", err)
	}
	for _, replacement := range []struct {
		sql, down string
		mode      migrations.TransactionMode
	}{
		{"SELECT 1;", "", migrations.TransactionModeDefault},
		{trustedDeviceIssueSQL, "", migrations.TransactionModeNone},
		{trustedDeviceIssueSQL, "SELECT 1;", migrations.TransactionModeDefault},
	} {
		step, err := migrations.NewMigration(10, "identity_mfa_trusted_device_issuance", replacement.mode, replacement.sql, replacement.down)
		if err != nil {
			t.Fatal(err)
		}
		bad := valid
		bad.Base = trustedDeviceRevokeStorageHistory{step}
		if got, err := bad.Load(t.Context()); err == nil || got != nil {
			t.Fatal("substituted native issuance admitted")
		}
	}
	installed, err := valid.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (PrivacyExportTrustedDeviceSubjectMigrationSource{Base: trustedDeviceRevokeStorageHistory(installed), Version: 16}).Load(t.Context()); err == nil || got != nil {
		t.Fatal("already present index migration admitted twice")
	}
	failure := errors.New("base unavailable")
	valid.Base = privacyTrustedDeviceSubjectFailedSource{failure}
	if got, err := valid.Load(t.Context()); !errors.Is(err, failure) || got != nil {
		t.Fatal("base failure lost", err)
	}
}

type privacyTrustedDeviceSubjectFailedSource struct{ err error }

func (s privacyTrustedDeviceSubjectFailedSource) Load(context.Context) ([]migrations.Migration, error) {
	return nil, s.err
}
