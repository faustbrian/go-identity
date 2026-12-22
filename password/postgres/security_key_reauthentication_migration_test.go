package passwordpostgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSecurityKeyProofMigrationPreservesActualInstalledPredicates(t *testing.T) {
	phone := PhoneChangeReauthenticationMigrationSource{Base: PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}, Version: 72}
	lifecycle := OrganizationLifecycleReauthenticationMigrationSource{Base: phone, Version: 120}
	anonymize := UserAnonymizeConsumptionMigrationSource{Base: lifecycle, AddVersion: 130, ValidateVersion: 131, CutoverVersion: 132}
	deletion := OrganizationDeletionReauthenticationMigrationSource{Base: anonymize, AddVersion: 140, ValidateVersion: 141, CutoverVersion: 142}
	for name, base := range map[string]migrations.Source{"default": MigrationSource{}, "phone": phone, "anonymize": anonymize, "organization deletion": deletion} {
		t.Run(name, func(t *testing.T) {
			before, err := base.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			source := SecurityKeyReauthenticationMigrationSource{Base: organizationDeletionHistorySource(before), AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}
			after, err := source.Load(t.Context())
			if err != nil || len(after) != len(before)+3 {
				t.Fatal("exact native history rejected", err)
			}
			for i, old := range before {
				if after[i] != old {
					t.Fatal("installed proof history changed")
				}
			}
			for _, suffix := range after[len(before):] {
				if suffix.DownSQL() != "" {
					t.Fatal("destructive downgrade offered")
				}
			}
			add, validate, cutover := after[len(before)], after[len(before)+1], after[len(before)+2]
			if !strings.Contains(add.UpSQL(), "NOT VALID") || !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(cutover.UpSQL(), "convalidated") {
				t.Fatal("expansion lacks staged validation/cutover")
			}
			for _, index := range []int{len(before), len(before) + 2} {
				sql := after[index].UpSQL()
				if !strings.Contains(sql, "'identity.mfa.security-key-register-options'") || !strings.Contains(sql, "'identity.mfa.enable'") || strings.Contains(sql, "'identity.mfa.security-key-register-verify'") {
					t.Fatal("wrong consumption purpose expansion")
				}
				if name == "anonymize" || name == "organization deletion" {
					if !strings.Contains(sql, "'identity.user.anonymize'") {
						t.Fatal("installed anonymize purpose lost")
					}
				}
				if name == "organization deletion" && !strings.Contains(sql, "'identity.organization.delete'") {
					t.Fatal("installed organization purpose lost")
				}
			}
			last := before[len(before)-1]
			before[len(before)-1], err = migrations.NewMigration(last.Version(), last.Name(), last.TransactionMode(), last.UpSQL()+"\nSELECT 1;", last.DownSQL())
			if err != nil {
				t.Fatal(err)
			}
			source.Base = organizationDeletionHistorySource(before)
			if got, err := source.Load(t.Context()); err == nil || got != nil {
				t.Fatal("changed native predecessor accepted")
			}
		})
	}
}

func TestSecurityKeyProofMigrationRejectsPartialOrInvalidHistory(t *testing.T) {
	base := UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 100, ValidateVersion: 101, CutoverVersion: 102}
	history, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, count := range []int{1, 2} {
		input := organizationDeletionHistorySource(history[:len(history)-count])
		if got, err := (SecurityKeyReauthenticationMigrationSource{Base: input, AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}).Load(t.Context()); err == nil || got != nil {
			t.Fatal("partial native rollout accepted")
		}
	}
	for _, source := range []SecurityKeyReauthenticationMigrationSource{{}, {Base: MigrationSource{}, AddVersion: 7, ValidateVersion: 8, CutoverVersion: 9}, {Base: MigrationSource{}, AddVersion: 100, ValidateVersion: 100, CutoverVersion: 102}} {
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid ordering returned history")
		}
	}
	source := SecurityKeyReauthenticationMigrationSource{Base: MigrationSource{}, AddVersion: 100, ValidateVersion: 101, CutoverVersion: 102}
	var absent context.Context
	//glippy:ignore nil-flow -- this test proves a nil context is rejected.
	if got, err := source.Load(absent); err == nil || got != nil {
		t.Fatal("nil context returned history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); err != context.Canceled || got != nil {
		t.Fatal("cancellation lost", err)
	}
}
