package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSCIMStandaloneTerminalPreconditionPreparationMigrationHistory(t *testing.T) {
	base := terminalPreconditionPreparationMigrationBase()
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := SCIMStandaloneTerminalPreconditionPreparationMigrationSource{Base: base, Version: 19}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(before)+1 || !slices.Equal(history[:len(before)], before) {
		t.Fatal("terminal precondition selection changed its installed native history", err)
	}
	step := history[len(before)]
	if step.Version() != 19 || step.Name() != "identity_scim_standalone_terminal_precondition_preparation" ||
		step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("expected one explicitly selected forward-only transactional guard replacement")
	}
	want, err := scimStandaloneTerminalPreconditionPreparationSQL()
	if err != nil || step.UpSQL() != want {
		t.Fatal("migration did not return its exact selected guard", err)
	}
	history[0] = step
	again, err := source.Load(t.Context())
	if err != nil || !slices.Equal(again[:len(before)], before) {
		t.Fatal("returned history aliased its native base", err)
	}
}

func TestSCIMStandaloneTerminalPreconditionPreparationRejectsIncompleteHistory(t *testing.T) {
	base := terminalPreconditionPreparationMigrationBase()
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var nilBase terminalPreconditionPreparationTestSource
	for _, invalid := range []SCIMStandaloneTerminalPreconditionPreparationMigrationSource{
		{Version: 19},
		{Base: nilBase, Version: 19},
		{Base: base},
		{Base: base, Version: 18},
		{Base: base, Version: migrations.Version(math.MaxInt64) + 1},
		{Base: MigrationSource{}, Version: 19},
		{Base: terminalPreconditionPreparationHistory(before[:len(before)-1]), Version: 19},
	} {
		if history, err := invalid.Load(t.Context()); err == nil || history != nil {
			t.Fatal("accepted missing native custody history or an invalid successor", err)
		}
	}
	for _, index := range []int{len(before) - 2, len(before) - 1} {
		changed := slices.Clone(before)
		old := changed[index]
		changed[index], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), old.UpSQL()+"\nSELECT 1;", "")
		if err != nil {
			t.Fatal(err)
		}
		if history, err := (SCIMStandaloneTerminalPreconditionPreparationMigrationSource{
			Base: terminalPreconditionPreparationHistory(changed), Version: 19,
		}).Load(t.Context()); err == nil || history != nil {
			t.Fatal("accepted altered unstarted-retirement history", err)
		}
	}
	selected := SCIMStandaloneTerminalPreconditionPreparationMigrationSource{Base: base, Version: 19}
	if history, err := (SCIMStandaloneTerminalPreconditionPreparationMigrationSource{Base: selected, Version: 20}).Load(t.Context()); err == nil || history != nil {
		t.Fatal("accepted duplicate terminal-precondition selection", err)
	}
}

func TestSCIMStandaloneTerminalPreconditionPreparationPreservesSourceFailure(t *testing.T) {
	source := SCIMStandaloneTerminalPreconditionPreparationMigrationSource{Base: terminalPreconditionPreparationMigrationBase(), Version: 19}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled selection returned executable history", err)
	}
	failure := errors.New("native base unavailable")
	source.Base = terminalPreconditionPreparationTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, failure
	})
	if history, err := source.Load(t.Context()); !errors.Is(err, failure) || history != nil {
		t.Fatal("base failure lost its error or returned partial history", err)
	}
}

func TestSCIMStandaloneTerminalPreconditionPreparationReceiptFormat(t *testing.T) {
	operation := standaloneSCIMPatchRegistration().Operation
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant-a", UserID: "original-user", ActorID: "scim-actor",
		ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID,
		PolicyID: "original-policy", PolicyVersion: 7, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		CorrelationID: "AAAAAAAAAAAAAAAAAAAAAQ", RecordID: "original-record",
	}
	claim := claimRequest{safeFields: commandSafeFields(binding, &operation), feature: &operation}
	result := featureOutcome(binding, &operation, identity.CommitOutcomeNotCommitted, 0)
	wire, err := encodeJournalResultFailure(claim, result, FeatureFailurePrecondition, "conflict")
	if err != nil {
		t.Fatal("encode the real typed native terminal result", err)
	}
	bound, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	if string(wire) != `{"Binding":`+string(bound)+scimStandaloneTerminalPreconditionReceiptSuffix {
		t.Fatal("storage predicate diverged from the native version-1 precondition receipt")
	}
	decoded, code, err := decodeJournalResultFailure(claim, wire, "conflict")
	if err != nil || decoded.Binding != binding || decoded.Outcome != identity.CommitOutcomeNotCommitted || code != FeatureFailurePrecondition {
		t.Fatal("the exact storage format did not round-trip through the canonical native decoder", err)
	}
	for _, other := range []FeatureFailureCode{0, FeatureFailureConflict, FeatureFailureUniqueness, FeatureFailureUserVersionMismatch} {
		wire, err := encodeJournalResultFailure(claim, result, other, "conflict")
		if err != nil {
			t.Fatal("encode a distinct native failure class", err)
		}
		if string(wire) == `{"Binding":`+string(bound)+scimStandaloneTerminalPreconditionReceiptSuffix {
			t.Fatal("storage format cannot distinguish the selected native precondition from another result")
		}
	}
}

func terminalPreconditionPreparationMigrationBase() migrations.Source {
	keys := RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 11}
	disposition := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 12, ValidationVersion: 13}
	provenance := SCIMStandalonePreparationProvenanceMigrationSource{Base: disposition, Version: 14, ValidationVersion: 15, IndexVersion: 16}
	return SCIMStandaloneUnstartedPreparationMigrationSource{Base: provenance, Version: 17, ValidationVersion: 18}
}

type terminalPreconditionPreparationTestSource func(context.Context) ([]migrations.Migration, error)

func (s terminalPreconditionPreparationTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}

func terminalPreconditionPreparationHistory(history []migrations.Migration) migrations.Source {
	return terminalPreconditionPreparationTestSource(func(context.Context) ([]migrations.Migration, error) {
		return history, nil
	})
}
