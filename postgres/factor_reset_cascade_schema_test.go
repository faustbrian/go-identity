package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

type factorResetCascadeHistory struct {
	steps []migrations.Migration
	err   error
}

func (s *factorResetCascadeHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), s.steps...), s.err
}

func factorResetCascadeBase() migrations.Source {
	return IdentifierRemovalCascadeMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
}

func TestFactorResetCascadeMigrationPreservesExactlySelectedPredecessorProfiles(t *testing.T) {
	email := factorResetCascadeBase()
	phone := PhoneRemovalCascadeMigrationSource{Base: email, Version: 12}
	change := PhoneChangeCascadeMigrationSource{Base: phone, Version: 13}
	for name, base := range map[string]migrations.Source{"email": email, "phone removal": phone, "phone change": change} {
		t.Run(name, func(t *testing.T) {
			prior, err := base.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			source := FactorResetCascadeMigrationSource{Base: base, Version: 20, ValidationVersion: 21}
			history, err := source.Load(t.Context())
			if err != nil || len(history) != len(prior)+2 {
				t.Fatalf("expected separate expansion and validation: %v", err)
			}
			for i, old := range prior {
				if history[i].Checksum() != old.Checksum() || history[i].Version() != old.Version() || history[i].Name() != old.Name() || history[i].UpSQL() != old.UpSQL() || history[i].DownSQL() != old.DownSQL() || history[i].TransactionMode() != old.TransactionMode() {
					t.Fatal("selected immutable predecessor changed")
				}
			}
			expand, validate := history[len(prior)], history[len(prior)+1]
			if expand.Name() != "identity_factor_reset_cascade_expand" || expand.Version() != 20 || validate.Name() != "identity_factor_reset_cascade_validate" || validate.Version() != 21 {
				t.Fatal("allocated expansion/validation identities changed")
			}
			for _, step := range []migrations.Migration{expand, validate} {
				if step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout='5s';") {
					t.Fatal("destructive, non-atomic or unbounded metadata change")
				}
			}
			parts := strings.Split(prior[len(prior)-1].UpSQL(), "ADD CONSTRAINT identity_cascade_scope CHECK (\n")
			if len(parts) != 2 {
				t.Fatal("fixture did not expose exact predecessor scope")
			}
			oldScope := strings.TrimSuffix(parts[1], ");\n")
			if !strings.Contains(expand.UpSQL(), oldScope+" OR\n") {
				t.Fatal("existing status/identifier/phone predicates were broadened or replaced")
			}
			if strings.Count(expand.UpSQL(), "NOT VALID") != 2 || strings.Contains(expand.UpSQL(), "VALIDATE CONSTRAINT") || strings.Contains(expand.UpSQL(), "CREATE TABLE") || strings.Contains(expand.UpSQL(), "identity.status_consumers") {
				t.Fatal("expansion scanned existing rows or created alternate storage")
			}
			if !strings.Contains(expand.UpSQL(), "(cascade_kind='lifecycle.cascade.factor_reset' AND authority_dimension='factor'\n   AND identifier_id IS NULL AND operation='identity.admin.mfa-reset'\n   AND trigger_event_type='factor.reset.v1')) NOT VALID;") {
				t.Fatal("factor reset scope was not exact")
			}
			if strings.Count(validate.UpSQL(), "VALIDATE CONSTRAINT") != 2 || strings.Contains(validate.UpSQL(), "DROP CONSTRAINT") || strings.Contains(validate.UpSQL(), "UPDATE ") {
				t.Fatal("validation changed native rows or removed enforcement")
			}
			if name == "email" && (strings.Contains(expand.UpSQL(), "identity.phone.remove") || strings.Contains(expand.UpSQL(), "identity.phone.update") || strings.Contains(expand.UpSQL(), "identifier.changed.v1")) {
				t.Fatal("factor reset implicitly activated optional phone schemas")
			}
			var absent migrations.Migration
			history[0] = absent
			again, err := source.Load(t.Context())
			if err != nil || again[0].Checksum() != prior[0].Checksum() {
				t.Fatal("caller changed retained predecessor history", err)
			}
		})
	}
}

func TestFactorResetCascadeMigrationRejectsMissingSubstitutedAndReorderedPredecessors(t *testing.T) {
	base := factorResetCascadeBase()
	prior, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]migrations.Migration) []migrations.Migration{
		"identifier absent": func(h []migrations.Migration) []migrations.Migration { return h[:len(h)-1] },
		"status absent": func(h []migrations.Migration) []migrations.Migration {
			return append(h[:len(h)-2:len(h)-2], h[len(h)-1])
		},
		"reordered": func(h []migrations.Migration) []migrations.Migration {
			h[len(h)-1], h[len(h)-2] = h[len(h)-2], h[len(h)-1]
			return h
		},
		"substituted SQL": func(h []migrations.Migration) []migrations.Migration {
			step, err := migrations.NewMigration(11, "identity_identifier_removal_cascade", migrations.TransactionModeDefault, "SELECT 1;", "")
			if err != nil {
				t.Fatal(err)
			}
			h[len(h)-1] = step
			return h
		},
		"duplicate predecessor": func(h []migrations.Migration) []migrations.Migration {
			step, err := migrations.NewMigration(12, "identity_identifier_removal_cascade", migrations.TransactionModeDefault, identifierRemovalCascadeSchemaSQL, "")
			if err != nil {
				t.Fatal(err)
			}
			return append(h, step)
		},
	} {
		t.Run(name, func(t *testing.T) {
			history := mutate(append([]migrations.Migration(nil), prior...))
			got, err := (FactorResetCascadeMigrationSource{Base: &factorResetCascadeHistory{steps: history}, Version: 20, ValidationVersion: 21}).Load(t.Context())
			var invalid identity.InvalidInputError
			if got != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid selected prerequisite admitted")
			}
		})
	}
}

func TestFactorResetCascadeMigrationRejectsInvalidAllocationAndPreservesCancellation(t *testing.T) {
	base := factorResetCascadeBase()
	for _, source := range []FactorResetCascadeMigrationSource{
		{}, {Base: (*factorResetCascadeHistory)(nil), Version: 20, ValidationVersion: 21},
		{Base: base, ValidationVersion: 21}, {Base: base, Version: 11, ValidationVersion: 21},
		{Base: base, Version: 20}, {Base: base, Version: 20, ValidationVersion: 20},
		{Base: base, Version: 20, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if got, err := source.Load(t.Context()); got != nil || err == nil {
			t.Fatal("invalid allocation admitted")
		}
	}
	source := FactorResetCascadeMigrationSource{Base: base, Version: 20, ValidationVersion: 21}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if got, err := source.Load(nil); got != nil || err == nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	sentinel := errors.New("base unavailable")
	source.Base = &factorResetCascadeHistory{err: sentinel}
	if got, err := source.Load(t.Context()); got != nil || !errors.Is(err, sentinel) {
		t.Fatal("base failure lost", err)
	}
}
