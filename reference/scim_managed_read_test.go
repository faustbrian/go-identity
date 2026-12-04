package reference

import (
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestManagedSCIMServiceProviderConfigRequiresManagedOwnerWithoutBulk(t *testing.T) {
	for _, config := range []StoreConfiguration{
		{HTTPManagedSCIMServiceProviderConfig: true},
		{HTTPManagedSCIMServiceProviderConfig: true, HTTPManagedSCIMUsersList: &HTTPManagedSCIMUsersListConfiguration{}, SCIMBulk: &SCIMBulkConfiguration{}},
	} {
		owner, field, err := managedSCIMUsersOptions(config)
		if owner != nil || field != managedSCIMProviderConfigField || err == nil {
			t.Fatal("managed capabilities selected without one independent resource owner")
		}
	}
	owner, _, err := managedSCIMUsersOptions(StoreConfiguration{
		HTTPManagedSCIMServiceProviderConfig: true,
		HTTPManagedSCIMUsersList:             &HTTPManagedSCIMUsersListConfiguration{},
	})
	if err != nil || owner == nil {
		t.Fatal("selected managed resource owner was not retained", err)
	}
}

func TestManagedSCIMSelectionKeepsExistingProjectionHistory(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{}}}
	base, err := ensureSCIMProjectionHistory(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	unselected, err := stores.managedSCIMReadMigrationCatalog(t.Context(), base)
	if err != nil || len(unselected) != 1 || unselected[0].namespace != scimProjectionHistory {
		t.Fatal("unselected reads changed existing SCIM history", err)
	}
	stores.state.features.httpManagedSCIMRead = &managedSCIMReadState{}
	for _, prior := range [][]migrationHistory{nil, base} {
		selected, err := stores.managedSCIMReadMigrationCatalog(t.Context(), prior)
		if err != nil || len(selected) != 2 || selected[0].namespace != scimProjectionHistory || selected[1].namespace != scimManagedHistory {
			t.Fatal("managed reads did not append one independent history", err)
		}
		if !slices.EqualFunc(selected[0].history, base[0].history, func(a, b migrations.Migration) bool { return a.Checksum() == b.Checksum() }) {
			t.Fatal("managed selection changed installed SCIM projection bytes")
		}
		managed := selected[1]
		if len(managed.history) != 1 || managed.history[0].Version() != scimManagedVersion || managed.owners[scimManagedVersion] != "scim/postgres" {
			t.Fatal("managed reads selected more than their native migration")
		}
	}
	stores.state.features.httpManagedSCIMRead = nil
	stores.state.features.httpManagedSCIMCreate = &managedSCIMCreateState{}
	create, err := stores.managedSCIMReadMigrationCatalog(t.Context(), base)
	if err != nil || len(create) != 3 || create[1].namespace != "identity_organization_credential_authority" || create[2].namespace != scimManagedHistory || len(create[2].history) != 1 || create[2].history[0].Version() != scimManagedVersion {
		t.Fatal("create alone did not select managed schema and its credential epoch dependency", err)
	}
	if bulk, err := stores.scimBulkMigrationCatalog(t.Context(), create); err != nil || len(bulk) != len(create) {
		t.Fatal("create alone must not select Bulk migrations", err)
	}
}

func TestManagedSCIMConnectionDeleteAppendsSelectedNativeHistory(t *testing.T) {
	ctx := t.Context()
	create := &managedSCIMCreateState{}
	stores := StoreSet{state: &storeState{features: &featureState{httpManagedSCIMCreate: create}}}
	baseline, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	create.deletion = &scimpg.ManagedConnectionCookieDeleter{}
	selected, err := stores.managedSCIMReadMigrationCatalog(ctx, nil)
	if err != nil || len(selected) != len(baseline)+1 {
		t.Fatal("connection deletion did not select one independent migration history", err)
	}
	for i, existing := range baseline {
		got := selected[i]
		if got.namespace != existing.namespace || !slices.EqualFunc(got.history, existing.history, func(a, b migrations.Migration) bool { return a.Checksum() == b.Checksum() }) {
			t.Fatal("connection deletion changed an installed prerequisite history")
		}
	}
	deletion := selected[len(selected)-1]
	native, err := (scimpg.ManagedConnectionDeletionMigrationSource{Version: 1, StateVersion: 2, ValidationVersion: 3}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hold, err := (scimpg.ManagedConnectionDeletionHoldMigrationSource{Version: 4}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(deletion.history, append(native, hold...), func(a, b migrations.Migration) bool { return a.Checksum() == b.Checksum() }) {
		t.Fatal("connection deletion did not select exact native admission, state, validation and hold steps in order")
	}
	for _, step := range deletion.history {
		if deletion.owners[step.Version()] != "scim/postgres" {
			t.Fatal("connection deletion history changed the schema owner")
		}
	}
}

func TestManagedSCIMDeprovisioningSelectsOneSharedMembershipHistory(t *testing.T) {
	ctx := t.Context()
	projection, err := ensureSCIMProjectionHistory(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := ensureDirectoryMembershipHistory(ctx, slices.Clone(projection))
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []struct {
		name  string
		state managedSCIMUsersState
	}{
		{"Delete", managedSCIMUsersState{deleteUser: true}},
		{"Patch", managedSCIMUsersState{patchUser: true}},
		{"Replace", managedSCIMUsersState{replaceUser: true}},
	} {
		t.Run(profile.name, func(t *testing.T) {
			stores := StoreSet{state: &storeState{features: &featureState{httpManagedSCIMUsers: &profile.state}}}
			for _, prior := range [][]migrationHistory{projection, installed} {
				selected, err := stores.managedSCIMReadMigrationCatalog(ctx, slices.Clone(prior))
				if err != nil || len(selected) != 4 {
					t.Fatal("missing existing membership, credential or SCIM migration history", err)
				}
				owners := 0
				for _, h := range selected {
					if h.namespace != directoryMembershipHistory {
						continue
					}
					owners++
					if len(h.history) != 1 || h.owners[1] != "organization/postgres" || h.history[0].Checksum() != installed[1].history[0].Checksum() {
						t.Fatal("changed the organization's existing membership migration")
					}
				}
				if owners != 1 {
					t.Fatal("duplicate or missing membership histories", owners)
				}
			}
		})
	}
}

func TestManagedSCIMGroupReadSharesTheSelectedNativeAndRateOwner(t *testing.T) {
	native := &ManagedSCIMConnectionConfiguration{}
	groups := &HTTPManagedSCIMGroupsReadConfiguration{
		Native: native, RateNamespace: "directory", RateKey: [32]byte{1},
		EnableGet: true,
	}
	config := StoreConfiguration{HTTPManagedSCIMGroupsRead: groups}
	owner, field, err := managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateNamespace != "directory" || owner.RateKey != groups.RateKey || field != "reference_http_managed_scim_groups_read" {
		t.Fatal("standalone Group Get did not own its exact managed configuration", err)
	}

	config.HTTPManagedSCIMUsersList = &HTTPManagedSCIMUsersListConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("same-value competing Group native and quota owners were accepted")
	}
	config.HTTPManagedSCIMGroupsRead = &HTTPManagedSCIMGroupsReadConfiguration{EnableList: true}
	owner, _, err = managedSCIMUsersOptions(config)
	if err != nil || owner == nil || *owner != *config.HTTPManagedSCIMUsersList {
		t.Fatal("co-selected Group List did not share the User route's exact owner", err)
	}

	for _, invalid := range []HTTPManagedSCIMGroupsReadConfiguration{
		{},
		{EnableList: true, MaximumMembers: -1},
		{EnableGet: true, MaximumMembers: 10001},
		{EnableList: true, RateNamespace: "second-quota"},
		{EnableGet: true, RateKey: [32]byte{2}},
	} {
		config.HTTPManagedSCIMGroupsRead = &invalid
		if _, _, err := managedSCIMUsersOptions(config); err == nil {
			t.Fatal("invalid or competing Group configuration was accepted")
		}
	}
}

func TestManagedSCIMDiscoveryRequiresBothAdvertisedCollections(t *testing.T) {
	users := &HTTPManagedSCIMUsersListConfiguration{Native: &ManagedSCIMConnectionConfiguration{}, RateNamespace: "directory"}
	groups := &HTTPManagedSCIMGroupsReadConfiguration{EnableGet: true, EnableList: true, MaximumMembers: 7}
	for _, config := range []StoreConfiguration{
		{HTTPManagedSCIMDiscovery: true},
		{HTTPManagedSCIMDiscovery: true, HTTPManagedSCIMUsersList: users},
		{HTTPManagedSCIMDiscovery: true, HTTPManagedSCIMGroupsRead: groups},
		{HTTPManagedSCIMDiscovery: true, HTTPManagedSCIMUsersList: users, HTTPManagedSCIMGroupsRead: &HTTPManagedSCIMGroupsReadConfiguration{EnableGet: true}},
	} {
		if _, _, err := managedSCIMUsersOptions(config); err == nil {
			t.Fatal("catalog advertised a collection that was not selected")
		}
	}
	config := StoreConfiguration{HTTPManagedSCIMDiscovery: true, HTTPManagedSCIMUsersList: users, HTTPManagedSCIMGroupsRead: groups}
	owner, _, err := managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != users.Native || owner.RateNamespace != users.RateNamespace {
		t.Fatal("catalog did not reuse the selected collection owner and quota", err)
	}
}

func TestManagedSCIMGroupSearchUsesTheSelectedOwnerAndMemberCeiling(t *testing.T) {
	native := &ManagedSCIMConnectionConfiguration{}
	search := &HTTPManagedSCIMGroupsSearchConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	config := StoreConfiguration{HTTPManagedSCIMGroupsSearch: search}
	owner, field, err := managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateNamespace != search.RateNamespace || owner.RateKey != search.RateKey || field != managedSCIMGroupsSearchField {
		t.Fatal("standalone Group Search did not select its exact owner and quota", err)
	}
	config.HTTPManagedSCIMGroupsRead = &HTTPManagedSCIMGroupsReadConfiguration{EnableList: true, Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group Search accepted a competing owner")
	}
	config.HTTPManagedSCIMGroupsSearch = &HTTPManagedSCIMGroupsSearchConfiguration{MaximumMembers: 0}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group Search accepted a different member ceiling")
	}
	config.HTTPManagedSCIMGroupsSearch.MaximumMembers = 2
	owner, field, err = managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateKey != search.RateKey || field != managedSCIMGroupsReadField {
		t.Fatal("co-selected Group Search did not share Group List's exact owner", err)
	}
}

func TestManagedSCIMRootSearchSharesTheSelectedOwnerAndMemberCeiling(t *testing.T) {
	native := &ManagedSCIMConnectionConfiguration{}
	option := &HTTPManagedSCIMRootSearchConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	config := StoreConfiguration{HTTPManagedSCIMRootSearch: option}
	owner, field, err := managedSCIMUsersOptions(config)
	if err != nil || field != "reference_http_managed_scim_root_search" || owner == nil || owner.Native != native || owner.RateNamespace != "directory" || owner.RateKey != ([32]byte{1}) {
		t.Fatal("standalone mixed Search did not select its native and rate owner", err)
	}
	config.HTTPManagedSCIMGroupsRead = &HTTPManagedSCIMGroupsReadConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 1, EnableGet: true, EnableList: true}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("mixed Search installed a competing owner and ceiling")
	}
	config.HTTPManagedSCIMRootSearch = &HTTPManagedSCIMRootSearchConfiguration{MaximumMembers: 1}
	if owner, _, err := managedSCIMUsersOptions(config); err != nil || owner == nil || owner.Native != native {
		t.Fatal("mixed Search did not share the existing exact owner and ceiling", err)
	}
	config.HTTPManagedSCIMRootSearch.MaximumMembers = 0
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("mixed Search accepted a different Group ceiling")
	}
}

func TestManagedSCIMGroupReplaceSharesTheSelectedOwnerAndMemberCeiling(t *testing.T) {
	native := &ManagedSCIMConnectionConfiguration{}
	standalone := &HTTPManagedSCIMGroupsReplaceConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	config := StoreConfiguration{HTTPManagedSCIMGroupsReplace: standalone}
	owner, field, err := managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateNamespace != standalone.RateNamespace || owner.RateKey != standalone.RateKey || field != managedSCIMGroupsReplaceField {
		t.Fatal("standalone Group Replace did not select its exact owner and quota", err)
	}
	config.HTTPManagedSCIMGroupsCreate = &HTTPManagedSCIMGroupsCreateConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group Replace accepted a second native/rate owner")
	}
	config.HTTPManagedSCIMGroupsReplace = &HTTPManagedSCIMGroupsReplaceConfiguration{MaximumMembers: 1}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group Replace accepted a different member ceiling")
	}
	config.HTTPManagedSCIMGroupsReplace.MaximumMembers = 2
	owner, field, err = managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateKey != standalone.RateKey || field != managedSCIMGroupsCreateField {
		t.Fatal("co-selected Group Replace did not reuse the Create route's owner", err)
	}
}

func TestManagedSCIMGroupPatchSharesTheSelectedOwnerAndMemberCeiling(t *testing.T) {
	native := &ManagedSCIMConnectionConfiguration{}
	standalone := &HTTPManagedSCIMGroupsPatchConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	config := StoreConfiguration{HTTPManagedSCIMGroupsPatch: standalone}
	owner, field, err := managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateNamespace != standalone.RateNamespace || owner.RateKey != standalone.RateKey || field != managedSCIMGroupsPatchField {
		t.Fatal("standalone Group PATCH did not select its exact owner and quota", err)
	}
	config.HTTPManagedSCIMGroupsReplace = &HTTPManagedSCIMGroupsReplaceConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 2}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group PATCH accepted a competing managed owner")
	}
	config.HTTPManagedSCIMGroupsPatch = &HTTPManagedSCIMGroupsPatchConfiguration{MaximumMembers: 1}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group PATCH accepted a different member ceiling")
	}
	config.HTTPManagedSCIMGroupsPatch.MaximumMembers = 2
	owner, field, err = managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateKey != standalone.RateKey || field != managedSCIMGroupsReplaceField {
		t.Fatal("co-selected Group PATCH did not share the exact PUT owner and quota", err)
	}
}

func TestManagedSCIMGroupDeleteUsesTheSelectedOwnerAndMemberCeiling(t *testing.T) {
	native := &ManagedSCIMConnectionConfiguration{}
	deleteOption := &HTTPManagedSCIMGroupsDeleteConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 4}
	config := StoreConfiguration{HTTPManagedSCIMGroupsDelete: deleteOption}
	owner, field, err := managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != native || owner.RateNamespace != deleteOption.RateNamespace || owner.RateKey != deleteOption.RateKey || field != managedSCIMGroupsDeleteField {
		t.Fatal("standalone Group DELETE did not retain its owned native and quota selection", err)
	}
	patch := &HTTPManagedSCIMGroupsPatchConfiguration{Native: native, RateNamespace: "directory", RateKey: [32]byte{1}, MaximumMembers: 4}
	config.HTTPManagedSCIMGroupsPatch = patch
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group DELETE accepted a duplicate native or quota owner")
	}
	config.HTTPManagedSCIMGroupsDelete = &HTTPManagedSCIMGroupsDeleteConfiguration{MaximumMembers: 0}
	if _, _, err := managedSCIMUsersOptions(config); err == nil {
		t.Fatal("co-selected Group DELETE accepted a different member ceiling")
	}
	config.HTTPManagedSCIMGroupsDelete.MaximumMembers = patch.MaximumMembers
	owner, field, err = managedSCIMUsersOptions(config)
	if err != nil || owner == nil || owner.Native != patch.Native || owner.RateNamespace != patch.RateNamespace || owner.RateKey != patch.RateKey || field != managedSCIMGroupsPatchField {
		t.Fatal("co-selected Group DELETE did not share the exact Group PATCH profile", err)
	}
}
