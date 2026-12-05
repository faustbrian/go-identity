package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationNativeIndexRequiresButDoesNotBlockReferencePredecessor(t *testing.T) {
	const owner ModuleID = "passkey/postgres"
	base := planFixture(t, "identity_passkey", owner, 3)
	index, err := userAnonymizationPasskeyMigrationSource().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	suffix := migrationHistory{namespace: UserAnonymizationPasskeyMigrationNamespace, history: index,
		owners: map[migrations.Version]ModuleID{userAnonymizationPasskeyMigrationVersion: owner}, nativeOnly: true}
	status := suffix.project(nil)
	input := []migrationSnapshot{base, {history: suffix, statuses: status}}
	if _, err := buildMigrationPlan(input, []ModuleID{owner}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatal("an unrelated required preinstalled native history no longer blocks planning", err)
	}
	input[1].history.nativeAfterReference = true
	if migrationSourceDigest(input[1].history) == migrationSourceDigest(suffix) {
		t.Fatal("the new application ordering is not bound into the plan")
	}
	plan, err := buildMigrationPlan(input, []ModuleID{owner})
	if err != nil || len(plan.Steps) != 3 || status[owner].Compatibility != MigrationRequired {
		t.Fatal("database bootstrap cannot plan the prerequisite while retaining missing native readiness", len(plan.Steps), err)
	}
	request := ReferenceMigrationApplyRequest{CommandID: "anonymize_migration_01", Plan: plan}
	command, err := migrationCommand(request, input, [32]byte{1}, [32]byte{2})
	if err != nil || len(command.Histories) != 2 || len(command.Batches) != 3 || command.Histories[1].Source[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("the concurrent native migration disappeared from validation or leaked into transactional batches", err)
	}
}
