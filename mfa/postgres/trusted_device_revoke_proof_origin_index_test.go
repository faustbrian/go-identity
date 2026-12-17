package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func trustedDeviceRevokeProofOriginIndexBase() migrations.Source {
	return TrustedDeviceRevokeFactorMigrationSource{Base: trustedDeviceRevokeFactorPredecessor(), Version: 9, ValidationVersion: 10, CutoverVersion: 11}
}

func TestTrustedDeviceRevokeProofOriginIndexPreservesExactNativeHistory(t *testing.T) {
	base := trustedDeviceRevokeProofOriginIndexBase()
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (TrustedDeviceRevokeProofOriginIndexMigrationSource{Base: base, Version: 12}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("missing isolated concurrent origin-index stage", err)
	}
	for i, old := range before {
		if old != after[i] {
			t.Fatal("native issuance/use history changed", i)
		}
	}
	last := after[len(after)-1]
	if last.Name() != "identity_mfa_trusted_device_revoke_proof_origin_index" || last.Version() != 12 ||
		last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" ||
		last.UpSQL() != `CREATE INDEX CONCURRENTLY mfa_trusted_device_revoke_proof_origin ON identity_mfa.factor_verifications(tenant_id,user_id,used_command_id,used_purpose,proof_id) WHERE used_purpose='identity.mfa.trusted-device-revoke' AND used_command_id IS NOT NULL;` {
		t.Fatal("original-use index must be exact, partial, nonunique, forward-only and concurrent")
	}
}

func TestTrustedDeviceRevokeProofOriginIndexRejectsAmbiguousHistory(t *testing.T) {
	history, err := trustedDeviceRevokeProofOriginIndexBase().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]TrustedDeviceRevokeProofOriginIndexMigrationSource{
		"nil base":              {Version: 12},
		"typed nil":             {Base: (*MigrationSource)(nil), Version: 12},
		"zero version":          {Base: trustedDeviceRevokeProofOriginIndexBase()},
		"overlap":               {Base: trustedDeviceRevokeProofOriginIndexBase(), Version: 11},
		"overflow":              {Base: trustedDeviceRevokeProofOriginIndexBase(), Version: migrations.Version(math.MaxUint64)},
		"missing proof history": {Base: MigrationSource{Version: 1}, Version: 12},
		"purpose not cut over":  {Base: trustedDeviceRevokeFactorPredecessor(), Version: 12},
		"truncated cutover":     {Base: trustedDeviceRevokeStorageHistory(history[:len(history)-1]), Version: 12},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := bad.Load(t.Context()); err == nil || got != nil {
				t.Fatal("ambiguous original-use history accepted")
			}
		})
	}
	valid := TrustedDeviceRevokeProofOriginIndexMigrationSource{Base: trustedDeviceRevokeProofOriginIndexBase(), Version: 12}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := valid.Load(nil); err == nil || got != nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := valid.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation lost", err)
	}
	installed, err := valid.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (TrustedDeviceRevokeProofOriginIndexMigrationSource{Base: trustedDeviceRevokeStorageHistory(installed), Version: 13}).Load(t.Context()); err == nil || got != nil {
		t.Fatal("duplicate original-use index accepted")
	}
}
