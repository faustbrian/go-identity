package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func phoneOTPMFAIndexBase() migrations.Source {
	return TOTPFactorMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
}

func TestPhoneOTPMFAConfirmedTOTPIndexPreservesHistory(t *testing.T) {
	base := phoneOTPMFAIndexBase()
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (PhoneOTPMFAConfirmedTOTPIndexMigrationSource{Base: base, Version: 3}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("missing isolated concurrent confirmed-factor index", err)
	}
	for i, old := range before {
		if old != after[i] {
			t.Fatal("existing native authority/factor migration changed", i)
		}
	}
	last := after[len(after)-1]
	if last.Version() != 3 || last.Name() != "identity_mfa_phone_otp_confirmed_totp_index" ||
		last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" ||
		last.UpSQL() != `CREATE INDEX CONCURRENTLY mfa_confirmed_totp_by_user ON identity_mfa.totp_factors(tenant_id,user_id,factor_id) WHERE state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL;` {
		t.Fatal("confirmed-factor index must be concurrent, partial, nonunique and forward-only")
	}
}

func TestPhoneOTPMFAConfirmedTOTPIndexRejectsUnknownHistory(t *testing.T) {
	history, err := phoneOTPMFAIndexBase().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changed := append([]migrations.Migration(nil), history...)
	changed[1], err = migrations.NewMigration(2, history[1].Name(), migrations.TransactionModeDefault, history[1].UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string]PhoneOTPMFAConfirmedTOTPIndexMigrationSource{
		"nil base":          {Version: 3},
		"typed nil":         {Base: (*MigrationSource)(nil), Version: 3},
		"zero version":      {Base: phoneOTPMFAIndexBase()},
		"overlap":           {Base: phoneOTPMFAIndexBase(), Version: 2},
		"overflow":          {Base: phoneOTPMFAIndexBase(), Version: migrations.Version(math.MaxUint64)},
		"missing TOTP":      {Base: MigrationSource{Version: 1}, Version: 3},
		"missing authority": {Base: trustedDeviceRevokeStorageHistory(history[1:]), Version: 3},
		"substituted TOTP":  {Base: trustedDeviceRevokeStorageHistory(changed), Version: 3},
		"unordered":         {Base: trustedDeviceRevokeStorageHistory{history[1], history[0]}, Version: 3},
		"duplicate TOTP":    {Base: trustedDeviceRevokeStorageHistory{history[0], history[1], history[1]}, Version: 3},
	} {
		t.Run(name, func(t *testing.T) {
			if result, err := source.Load(t.Context()); err == nil || result != nil {
				t.Fatal("unknown native history accepted")
			}
		})
	}
	valid := PhoneOTPMFAConfirmedTOTPIndexMigrationSource{Base: phoneOTPMFAIndexBase(), Version: 3}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if result, err := valid.Load(nil); err == nil || result != nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := valid.Load(ctx); !errors.Is(err, context.Canceled) || result != nil {
		t.Fatal("cancellation lost", err)
	}
	installed, err := valid.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := (PhoneOTPMFAConfirmedTOTPIndexMigrationSource{Base: trustedDeviceRevokeStorageHistory(installed), Version: 4}).Load(t.Context()); err == nil || result != nil {
		t.Fatal("duplicate confirmed-factor index accepted")
	}
}
