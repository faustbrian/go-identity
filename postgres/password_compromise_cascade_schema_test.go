package postgres

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// The password compromise cascade follows every selected predecessor profile,
// preserves its history, and rebuilds the scope check with each installed arm
// plus its own.
func TestPasswordCompromiseCascadeMigrationKeepsEverySelectedArm(t *testing.T) {
	email := factorResetCascadeBase()
	phone := PhoneRemovalCascadeMigrationSource{Base: email, Version: 12}
	change := PhoneChangeCascadeMigrationSource{Base: phone, Version: 13}
	factor := FactorResetCascadeMigrationSource{Base: change, Version: 14, ValidationVersion: 15}
	for name, tc := range map[string]struct {
		base        migrations.Source
		arms, avoid []string
	}{
		"email":        {email, []string{"identity.email.address-remove'"}, []string{"identity.phone.remove", "identity.phone.update", "factor_reset"}},
		"phone":        {phone, []string{"'identity.phone.remove'"}, []string{"identity.phone.update", "factor_reset"}},
		"phone change": {change, []string{"'identity.phone.update'", "'identifier.changed.v1'"}, []string{"factor_reset"}},
		"factor reset": {factor, []string{"'identity.phone.update'", "lifecycle.cascade.factor_reset", "'factor.reset.v1'"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			prior, err := tc.base.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			history, err := (PasswordCompromiseCascadeMigrationSource{Base: tc.base, Version: 20, ValidationVersion: 21}).Load(t.Context())
			if err != nil || len(history) != len(prior)+2 {
				t.Fatal("expected separate expansion and validation", err)
			}
			for i, old := range prior {
				if history[i].Checksum() != old.Checksum() || history[i].Name() != old.Name() {
					t.Fatal("selected immutable predecessor changed")
				}
			}
			expand, validate := history[len(prior)], history[len(prior)+1]
			if expand.Name() != "identity_password_compromise_cascade_expand" || expand.Version() != 20 || validate.Name() != "identity_password_compromise_cascade_validate" || validate.Version() != 21 {
				t.Fatal("allocated expansion and validation identities changed")
			}
			sql := expand.UpSQL()
			for _, want := range append(tc.arms, "cascade_kind='status'", "'password.compromised.v1'", "lifecycle.cascade.password_compromise", "authority_dimension='credential'", "NOT VALID") {
				if !strings.Contains(sql, want) {
					t.Fatal("the rebuilt scope check lost an arm", want)
				}
			}
			for _, unwanted := range tc.avoid {
				if strings.Contains(sql, unwanted) {
					t.Fatal("the rebuilt scope check invented an uninstalled arm", unwanted)
				}
			}
			if !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT identity_cascade_scope") {
				t.Fatal("validation does not scan the rebuilt scope")
			}
		})
	}
}

// Every source that rebuilds the scope check refuses to follow the password
// compromise cascade, so its arm cannot be dropped; the cascade itself refuses
// incomplete or repeated predecessors.
func TestPasswordCompromiseCascadeMigrationOrder(t *testing.T) {
	var invalid identity.InvalidInputError
	installed := PasswordCompromiseCascadeMigrationSource{Base: factorResetCascadeBase(), Version: 20, ValidationVersion: 21}
	for name, source := range map[string]migrations.Source{
		"factor reset after":    FactorResetCascadeMigrationSource{Base: installed, Version: 30, ValidationVersion: 31},
		"phone removal after":   PhoneRemovalCascadeMigrationSource{Base: installed, Version: 30},
		"repeated":              PasswordCompromiseCascadeMigrationSource{Base: installed, Version: 30, ValidationVersion: 31},
		"no identifier cascade": PasswordCompromiseCascadeMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 20, ValidationVersion: 21},
		"version collision":     PasswordCompromiseCascadeMigrationSource{Base: factorResetCascadeBase(), Version: 11, ValidationVersion: 21},
		"validation first":      PasswordCompromiseCascadeMigrationSource{Base: factorResetCascadeBase(), Version: 21, ValidationVersion: 21},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := source.Load(t.Context()); !errors.As(err, &invalid) {
				t.Fatal("an unsafe migration order was accepted", err)
			}
		})
	}
	phoneChange := PhoneChangeCascadeMigrationSource{Base: PasswordCompromiseCascadeMigrationSource{Base: PhoneRemovalCascadeMigrationSource{Base: factorResetCascadeBase(), Version: 12}, Version: 20, ValidationVersion: 21}, Version: 30}
	if _, err := phoneChange.Load(t.Context()); !errors.As(err, &invalid) {
		t.Fatal("phone change followed the password compromise cascade", err)
	}
}
