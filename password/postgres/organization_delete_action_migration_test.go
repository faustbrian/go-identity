package passwordpostgres

import (
	"context"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOrganizationDeletionProofMigrationRetainsCompleteAnonymizeMaterialSuffix(t *testing.T) {
	ctx := t.Context()
	lifecycle := OrganizationLifecycleReauthenticationMigrationSource{Base: PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}, Version: 120}
	consumption := UserAnonymizeConsumptionMigrationSource{Base: lifecycle, AddVersion: 130, ValidateVersion: 131, CutoverVersion: 132}
	material := UserAnonymizeMaterialMigrationSource{Base: consumption, AddVersion: 140, ValidateVersion: 141, CutoverVersion: 142}
	installed, err := material.Load(ctx)
	if err != nil {
		t.Fatal("existing material owner rejected complete native predecessor", err)
	}
	for name, base := range map[string]migrations.Source{"native source": material, "retained installed bytes": organizationDeletionHistorySource(installed)} {
		t.Run(name, func(t *testing.T) {
			loaded, err := (OrganizationDeletionReauthenticationMigrationSource{Base: base, AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}).Load(ctx)
			if err != nil || len(loaded) != len(installed)+3 {
				t.Fatal("valid complete lifecycle/consumption/material history prevented deletion proof selection", err)
			}
			for i, old := range installed {
				if loaded[i] != old {
					t.Fatal("deletion migration changed installed material or consumption bytes", old.Name())
				}
			}
			for _, index := range []int{len(installed), len(installed) + 2} {
				for _, purpose := range []string{"identity.user.anonymize", "identity.organization.archive", "identity.organization.restore", "identity.organization.delete"} {
					if !strings.Contains(loaded[index].UpSQL(), "'"+purpose+"'") {
						t.Fatal("material suffix changed selected consumption purposes", loaded[index].Name(), purpose)
					}
				}
			}
		})
	}
	for offset, name := range []string{"material add", "material validate", "material cutover"} {
		t.Run("changed "+name, func(t *testing.T) {
			changed := append([]migrations.Migration(nil), installed...)
			index := len(changed) - 3 + offset
			old := changed[index]
			changed[index], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), old.UpSQL()+"\nSELECT 1;", old.DownSQL())
			if err != nil {
				t.Fatal(err)
			}
			got, err := (OrganizationDeletionReauthenticationMigrationSource{Base: organizationDeletionHistorySource(changed), AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}).Load(ctx)
			if err != password.ErrPasswordWork || got != nil {
				t.Fatal("changed native material suffix returned history", name, err)
			}
		})
	}
	for _, count := range []int{1, 2} {
		partial := installed[:len(installed)-count]
		got, err := (OrganizationDeletionReauthenticationMigrationSource{Base: organizationDeletionHistorySource(partial), AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}).Load(ctx)
		if err != password.ErrPasswordWork || got != nil {
			t.Fatal("incomplete installed material suffix returned history", count, err)
		}
	}
}

func TestOrganizationDeletionProofMigrationPreservesNativePredecessors(t *testing.T) {
	phone := PhoneChangeReauthenticationMigrationSource{Base: PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}, Version: 72}
	lifecycle := OrganizationLifecycleReauthenticationMigrationSource{Base: phone, Version: 120}
	optional := PasskeyDeletionReauthenticationMigrationSource{Base: PasskeyManagementReauthenticationMigrationSource{Base: PasskeyReauthenticationMigrationSource{Base: AnonymousUpgradeReauthenticationMigrationSource{Base: lifecycle, Version: 121}, Version: 122}, Version: 123}, Version: 124}
	anonymize := UserAnonymizeConsumptionMigrationSource{Base: optional, AddVersion: 125, ValidateVersion: 126, CutoverVersion: 127}
	for _, base := range []migrations.Source{lifecycle, optional, anonymize} {
		original, err := base.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		source := OrganizationDeletionReauthenticationMigrationSource{Base: base, AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}
		loaded, err := source.Load(context.Background())
		if err != nil || len(loaded) != len(original)+3 {
			t.Fatal("native selected predecessor rejected", err)
		}
		for i, step := range original {
			if loaded[i] != step {
				t.Fatal("organization deletion changed installed proof history")
			}
		}
		for _, step := range loaded[len(original):] {
			if step.DownSQL() != "" {
				t.Fatal("proof-purpose suffix offered destructive rollback")
			}
		}
		// Reconstruct from the exact published bytes, not a concrete Go source
		// type. Restart/configuration wrappers cannot discard optional history.
		source.Base = organizationDeletionHistorySource(original)
		if _, err := source.Load(context.Background()); err != nil {
			t.Fatal("retained native history lost reconstruction", err)
		}
	}
}

func TestOrganizationDeletionProofMigrationRejectsChangedOrPartialHistory(t *testing.T) {
	base := OrganizationLifecycleReauthenticationMigrationSource{Base: PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}, Version: 120}
	history, err := base.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	source := OrganizationDeletionReauthenticationMigrationSource{Base: base, AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}
	changed := append([]migrations.Migration(nil), history...)
	last := changed[len(changed)-1]
	changed[len(changed)-1], err = migrations.NewMigration(last.Version(), last.Name(), migrations.TransactionModeDefault, last.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	source.Base = organizationDeletionHistorySource(changed)
	if _, err := source.Load(context.Background()); err != password.ErrPasswordWork {
		t.Fatal("changed native constraint accepted", err)
	}
	anonymize := UserAnonymizeConsumptionMigrationSource{Base: base, AddVersion: 130, ValidateVersion: 131, CutoverVersion: 132}
	complete, err := anonymize.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	source.Base = organizationDeletionHistorySource(complete[:len(complete)-1])
	if _, err := source.Load(context.Background()); err != password.ErrPasswordWork {
		t.Fatal("partial prior consumption cutover accepted", err)
	}
	source.Base = EmailReauthenticationMigrationSource{}
	if _, err := source.Load(context.Background()); err != password.ErrPasswordWork {
		t.Fatal("missing organization proof predecessor accepted", err)
	}
	source.Base = base
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Load(ctx); err != context.Canceled {
		t.Fatal("migration cancellation lost", err)
	}
}
