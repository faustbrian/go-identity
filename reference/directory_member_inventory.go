package reference

import identity "github.com/faustbrian/go-identity"

// DirectoryMemberInventorySchema selects the forward native source and member
// provenance schema phase independently of custom roles or HTTP.
type DirectoryMemberInventorySchema uint8

const (
	// DirectoryMemberInventoryExpand installs the native source and member
	// storage. This phase is for migration, not for serving.
	DirectoryMemberInventoryExpand = DirectoryMemberInventorySchema(DirectoryRoleInventoryExpand)
	// DirectoryMemberInventoryValidate selects the native validation step and
	// permits use of an explicitly configured Group worker after initialization.
	DirectoryMemberInventoryValidate = DirectoryMemberInventorySchema(DirectoryRoleInventoryValidate)
)

func (p DirectoryMemberInventorySchema) valid() bool {
	return DirectoryRoleInventorySchema(p).valid()
}

// ComposeStoresWithDirectoryMemberInventory selects opt-in exact native member
// provenance and retained membership-only preview. It selects neither HTTP
// nor custom-role execution. Apply expansion and validation separately. Keep
// the validated history selected when disabling GroupSource.Apply. Existing
// sources and legacy grants are not backfilled.
func ComposeStoresWithDirectoryMemberInventory(c StoreConfiguration, d ReferenceDependencies, phase DirectoryMemberInventorySchema) (StoreSet, error) {
	if !phase.valid() || c.DirectorySync == nil || c.DirectorySync.GroupSource == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_directory_member_inventory_source"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{directoryMemberInventory: phase})
}

func (s *directorySyncState) providerSourceSchema() DirectoryRoleInventorySchema {
	if s == nil {
		return 0
	}
	if s.memberInventorySchema.valid() {
		return DirectoryRoleInventorySchema(s.memberInventorySchema)
	}
	return s.roleInventorySchema
}
