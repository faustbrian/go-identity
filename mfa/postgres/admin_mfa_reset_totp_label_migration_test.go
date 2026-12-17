package mfapostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func resetLabelPredecessor(management, revoke bool) migrations.Source {
	var source migrations.Source = MigrationSource{Version: 1}
	source = ContinuationMigrationSource{Base: source, Version: 2}
	source = TOTPFactorMigrationSource{Base: source, Version: 3}
	source = RecoveryMigrationSource{Base: source, Version: 4}
	source = URIRevealMigrationSource{Base: source, Version: 5}
	source = TOTPActivationMigrationSource{Base: source, Version: 6}
	source = PasswordContinuationMigrationSource{Base: source, Version: 7}
	source = FactorVerificationMigrationSource{Base: source, Version: 8}
	if management {
		source = FactorManagementMigrationSource{Base: source, Version: 9}
	}
	source = EmailChangeFactorMigrationSource{Base: source, Version: 13}
	if revoke {
		source = TrustedDeviceRevokeFactorMigrationSource{Base: source, Version: 14, ValidationVersion: 15, CutoverVersion: 16}
	}
	return source
}

func TestAdminMFAResetTOTPLabelMigrationRetainsExactLatePrefixes(t *testing.T) {
	var canonical []migrations.Migration
	for _, profile := range []struct{ management, revoke bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		base := resetLabelPredecessor(profile.management, profile.revoke)
		prior, err := base.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		history, err := (AdminMFAResetTOTPLabelMigrationSource{Base: base, Version: 40, ValidationVersion: 41}).Load(t.Context())
		if err != nil || len(history) != len(prior)+2 {
			t.Fatal("reset presentation history did not append after actual late predecessor", err)
		}
		if !reflect.DeepEqual(history[:len(prior)], prior) {
			t.Fatal("reset rewrote installed factor or proof-purpose history")
		}
		steps := history[len(prior):]
		for i, step := range steps {
			if step.Version() != migrations.Version(40+i) || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
				t.Fatal("reset presentation source changed its forward allocation")
			}
		}
		if canonical == nil {
			canonical = steps
		} else if !reflect.DeepEqual(steps, canonical) {
			t.Fatal("reset presentation SQL changed with selected predecessor profile")
		}
	}
}

func TestAdminMFAResetTOTPLabelMigrationRejectsMissingAndSubstitutedPredecessors(t *testing.T) {
	base := resetLabelPredecessor(false, false)
	for _, source := range []AdminMFAResetTOTPLabelMigrationSource{{}, {Base: base, Version: 13, ValidationVersion: 41}, {Base: base, Version: 40}, {Base: base, Version: 40, ValidationVersion: 40}, {Base: MigrationSource{Version: 1}, Version: 40, ValidationVersion: 41}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("reset presentation source accepted absent or conflicting predecessor")
		}
	}
	prior, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i, original := range prior {
		if original.Name() != "identity_mfa_email_change_factor_use" {
			continue
		}
		changed := append([]migrations.Migration(nil), prior...)
		changed[i], err = migrations.NewMigration(original.Version(), original.Name(), original.TransactionMode(), original.UpSQL()+"\nSELECT 1;", "")
		if err != nil {
			t.Fatal(err)
		}
		if history, err := (AdminMFAResetTOTPLabelMigrationSource{Base: resetLabelHistory(changed), Version: 40, ValidationVersion: 41}).Load(t.Context()); err == nil || history != nil {
			t.Fatal("same-name substituted proof history was adopted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (AdminMFAResetTOTPLabelMigrationSource{Base: base, Version: 40, ValidationVersion: 41}).Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("reset presentation source lost cancellation", err)
	}
}

type resetLabelHistory []migrations.Migration

func (h resetLabelHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), nil
}
