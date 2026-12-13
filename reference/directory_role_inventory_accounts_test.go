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

func TestDirectoryProviderSourceAdoptionCatalogWithoutDirectoryWorkers(t *testing.T) {
	ctx := t.Context()
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input := []migrationHistory{{history: base}}
	for _, phase := range []DirectoryRoleInventorySchema{DirectoryRoleInventoryExpand, DirectoryRoleInventoryValidate} {
		// A phase can retain the history when the direct administrator is not
		// configured. No directory worker is needed for either case.
		store := StoreSet{state: &storeState{features: &featureState{directoryProviderSourceAdoptionSchema: phase}}}
		catalog, err := store.socialOAuthMigrationCatalog(ctx, input)
		if err != nil {
			t.Fatal("load the canonical account predecessor", err)
		}
		catalog, err = store.directorySyncMigrationCatalog(ctx, catalog)
		if err != nil {
			t.Fatal("load source adoption histories without selecting a worker", err)
		}
		var namespaces []string
		for _, history := range catalog {
			namespaces = append(namespaces, history.namespace)
		}
		want := []string{"", "identity_social_kernel", "identity_organization_credential_authority", directoryRoleSourceHistory, directoryRoleProviderHistory, directoryProviderAdoptionHistory}
		if !slices.Equal(namespaces, want) || len(catalog[3].history) != int(phase)+2 || len(catalog[4].history) != 7 ||
			len(catalog[5].history) != 2*int(phase)-1 || catalog[5].activationBoundary != 2 {
			t.Fatal("adoption changed the native phases or selected unrelated worker histories", phase, namespaces)
		}
	}
}
