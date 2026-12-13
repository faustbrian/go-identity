package reference

import (
	"reflect"
	"slices"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDirectoryRoleInventorySelectsCanonicalAccountPrerequisiteBeforeProviders(t *testing.T) {
	ctx := t.Context()
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input := []migrationHistory{{history: base}}
	native, err := (kernel.AccountMigrationSource{Base: fixedMigrationSource(base), Version: 2400}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	directory := &directorySyncState{groups: &directoryGroupSource{roles: &directoryGroupRoleSource{}}}
	store := StoreSet{state: &storeState{features: &featureState{directorySync: directory}}}
	ordinary, err := store.socialOAuthMigrationCatalog(ctx, input)
	if err != nil || !reflect.DeepEqual(ordinary, input) {
		t.Fatal("ordinary directory selection changed the account catalog", err)
	}
	for _, phase := range []DirectoryRoleInventorySchema{DirectoryRoleInventoryExpand, DirectoryRoleInventoryValidate} {
		directory.roleInventorySchema = phase
		selected, err := store.socialOAuthMigrationCatalog(ctx, input)
		if err != nil || len(selected) != 2 || selected[1].namespace != "identity_social_kernel" {
			t.Fatal("selected provider vault has no canonical account predecessor", phase, err)
		}
		accounts := selected[1]
		if len(accounts.history) != 1 || accounts.history[0].Version() != 2400 ||
			accounts.history[0].Checksum() != native[len(native)-1].Checksum() || accounts.owners[2400] != "identity/postgres" {
			t.Fatal("selected account storage does not preserve the native canonical allocation")
		}
		complete, err := directoryRoleInventorySourceCatalog(ctx, selected, phase)
		if err != nil {
			t.Fatal(err)
		}
		accountIndex := slices.IndexFunc(complete, func(h migrationHistory) bool { return h.namespace == "identity_social_kernel" })
		providerIndex := slices.IndexFunc(complete, func(h migrationHistory) bool { return h.namespace == directoryRoleProviderHistory })
		if accountIndex < 0 || providerIndex <= accountIndex || !reflect.DeepEqual(complete[accountIndex], accounts) {
			t.Fatal("provider vault was selected before its canonical account owner")
		}
	}
	if len(input) != 1 || !reflect.DeepEqual(input[0].history, base) {
		t.Fatal("optional account selection mutated the caller's existing history")
	}
}
