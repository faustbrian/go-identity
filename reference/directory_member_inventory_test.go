package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestDirectoryMemberInventoryKeepsRoleStorageSeparate(t *testing.T) {
	ctx := t.Context()
	base, err := migrations.NewMigration(1, "identity_base", migrations.TransactionModeDefault, "SELECT 1", "")
	if err != nil {
		t.Fatal(err)
	}
	root, err := (kernel.RequestKeyMigrationSource{Base: fixedMigrationSource{base}, Version: 1017}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	groups := &directoryGroupSource{}
	directory := &directorySyncState{groups: groups}
	store := StoreSet{state: &storeState{features: &featureState{directorySync: directory}}}
	input := []migrationHistory{{history: root}}
	ordinary, err := store.directorySyncMigrationCatalog(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{directoryMemberInventoryHistory, directoryRoleSourceHistory, "identity_organization_directory_roles"} {
		if slices.ContainsFunc(ordinary, func(h migrationHistory) bool { return h.namespace == name }) {
			t.Fatal("ordinary Group selected optional inventory storage", name)
		}
	}
	for _, phase := range []DirectoryMemberInventorySchema{DirectoryMemberInventoryExpand, DirectoryMemberInventoryValidate} {
		directory.memberInventorySchema = phase
		catalog, err := store.directorySyncMigrationCatalog(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		position := func(name string) int {
			return slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == name })
		}
		provider, source := position(directoryRoleProviderHistory), position(directoryRoleSourceHistory)
		grant, member, roles := position("identity_organization_directory_grants"), position(directoryMemberInventoryHistory), position("identity_organization_directory_roles")
		if grant < 0 || member <= grant || roles <= grant || source < 0 || provider <= source {
			t.Fatal("member inventory did not order the real provider and storage owners", phase)
		}
		native, err := (organizationpg.DirectoryTeamMemberMigrationSource{Version: 1}).Load(ctx)
		if err != nil || len(catalog[member].history) != 1 || catalog[member].history[0].Checksum() != native[0].Checksum() {
			t.Fatal("Reference did not select the original Organization member storage", err)
		}
		if groups.roles != nil || groups.executor != nil || position("identity_organization_roles") >= 0 {
			t.Fatal("member inventory storage selected a role executor or custom-role history")
		}
	}
	if _, err := ComposeStoresWithDirectoryMemberInventory(StoreConfiguration{}, ReferenceDependencies{}, DirectoryMemberInventoryValidate); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("member inventory selection accepted a missing Group source", err)
	}
}
