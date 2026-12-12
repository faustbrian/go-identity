package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func trustedDeviceRevokeFactorPredecessor() migrations.Source {
	factors := TOTPFactorMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	recovery := RecoveryMigrationSource{Base: factors, Version: 3}
	proofs := FactorVerificationMigrationSource{Base: recovery, Version: 4}
	management := FactorManagementMigrationSource{Base: proofs, Version: 5}
	removal := FactorRemovalMigrationSource{Base: management, Version: 6}
	disable := DisableMigrationSource{Base: removal, Version: 7}
	return EmailChangeFactorMigrationSource{Base: disable, Version: 8}
}

func TestTrustedDeviceRevokeFactorMigrationPreservesInstalledHistory(t *testing.T) {
	base := trustedDeviceRevokeFactorPredecessor()
	prior, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := TrustedDeviceRevokeFactorMigrationSource{Base: base, Version: 9, ValidationVersion: 10, CutoverVersion: 11}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(prior)+3 {
		t.Fatal("missing separate expansion, validation or cutover", err)
	}
	for i, old := range prior {
		if old != history[i] {
			t.Fatal("installed factor proof history changed")
		}
	}
	for i, version := range []migrations.Version{9, 10, 11} {
		step := history[len(prior)+i]
		if step.Version() != version || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("invalid forward-only transactional proof migration")
		}
	}
}

func TestTrustedDeviceRevokeFactorMigrationRejectsInvalidHistory(t *testing.T) {
	valid := TrustedDeviceRevokeFactorMigrationSource{Base: trustedDeviceRevokeFactorPredecessor(), Version: 9, ValidationVersion: 10, CutoverVersion: 11}
	for name, change := range map[string]func(*TrustedDeviceRevokeFactorMigrationSource){
		"missing base":         func(s *TrustedDeviceRevokeFactorMigrationSource) { s.Base = nil },
		"typed nil base":       func(s *TrustedDeviceRevokeFactorMigrationSource) { s.Base = (*MigrationSource)(nil) },
		"missing expansion":    func(s *TrustedDeviceRevokeFactorMigrationSource) { s.Version = 0 },
		"installed version":    func(s *TrustedDeviceRevokeFactorMigrationSource) { s.Version = 8 },
		"missing validation":   func(s *TrustedDeviceRevokeFactorMigrationSource) { s.ValidationVersion = 0 },
		"overlapping validate": func(s *TrustedDeviceRevokeFactorMigrationSource) { s.ValidationVersion = s.Version },
		"overflow validation": func(s *TrustedDeviceRevokeFactorMigrationSource) {
			s.ValidationVersion = migrations.Version(math.MaxUint64)
		},
		"missing cutover":     func(s *TrustedDeviceRevokeFactorMigrationSource) { s.CutoverVersion = 0 },
		"overlapping cutover": func(s *TrustedDeviceRevokeFactorMigrationSource) { s.CutoverVersion = s.ValidationVersion },
		"overflow cutover": func(s *TrustedDeviceRevokeFactorMigrationSource) {
			s.CutoverVersion = migrations.Version(math.MaxUint64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			change(&bad)
			if history, err := bad.Load(t.Context()); err == nil || history != nil {
				t.Fatal("invalid proof migration configuration admitted")
			}
		})
	}
	if history, err := valid.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context admitted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := valid.Load(canceled); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("migration cancellation lost", err)
	}
}
