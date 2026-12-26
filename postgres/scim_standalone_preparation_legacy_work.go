package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// ReadSCIMStandalonePatchLegacyPreparationPresence reads legacy native managed
// standalone User PATCH custody for Work's immutable tenant in its existing
// transaction snapshot. Only the exact registered native SCIM scim-ack or
// settlement participant may call it with the original command during its
// synchronous ApplyFeature or CheckFeatureCommit invocation. Copies share the
// invocation, lifetime and failure state; callers must use Work serially.
//
// Install SCIMStandalonePreparationLegacyPresenceMigrationSource first. Missing
// or unusable access paths and storage/result failures return Unavailable,
// never successful absence. Invalid or off-phase calls return InvalidInput;
// cancellation is preserved. Rejection poisons usable Work. The earlier caller
// or Work deadline bounds the read, and its cursor is closed before return.
//
// True reports positive legacy custody; false reports absence only in this
// snapshot. Neither result attributes custody to a connection, authorizes an
// acknowledgement or erasure, or establishes retirement readiness. Concurrent
// legacy writes can invalidate absence. This method neither mutates custody nor
// begins, commits or closes a transaction; the native owner remains responsible
// for current authority, retention prerequisites and any retirement fencing.
func (w Work) ReadSCIMStandalonePatchLegacyPreparationPresence(ctx context.Context, owner FeatureExecutionContributor, command identity.Command) (bool, error) {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return false, err
	}
	if !scimStandaloneLegacyPresenceFeature(*w.state.feature) {
		return false, w.fail(ctx, identity.InvalidInputError{Field: "scim_legacy_preparation_presence"})
	}
	rows, err := w.Query(ctx, readSCIMStandalonePatchLegacyPreparationPresenceSQL,
		string(w.state.binding.TenantID), scimStandalonePreparationLegacyPredicateSQL)
	if err != nil {
		return false, w.fail(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return false, err
		}
		return false, w.fail(ctx, identity.UnavailableError{})
	}
	// Work's closed scalar profile accepts *bool but not **bool. Scanning the
	// catalog gate's SQL NULL into bool fails as Unavailable rather than turning
	// an absent or unusable access path into successful absence.
	var present bool
	if err := rows.Scan(&present); err != nil {
		return false, err
	}
	if rows.Next() {
		return false, w.fail(ctx, identity.UnavailableError{})
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, w.fail(ctx, err)
	}
	if err := w.usable(); err != nil {
		return false, err
	}
	return present, nil
}

func scimStandaloneLegacyPresenceFeature(feature FeatureRegistration) bool {
	if feature.Operation == scimConnectionDeletionSettlementOperation() &&
		feature.Contributor == scimConnectionDeletionSettlementDescriptor() {
		return true
	}
	// The organization deletion service actor reads the same boundary before
	// its own SCIM acknowledgement and settlement.
	for _, step := range []string{"scim-ack", "settle"} {
		if feature == (FeatureRegistration{Contributor: SCIMConnectionOrganizationDeletionDescriptor(), Operation: scimOrganizationDeletionStepOperation(step)}) {
			return true
		}
	}
	// This identifies the native consumer's read boundary only. It does not
	// register that operation or create acknowledgement/settlement authority.
	ack := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.scim-ack",
		SchemaID: "scim-connection-deletion-scim-ack-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
	owner := ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-scim-ack", Version: 1}
	return feature.Operation == ack && feature.Contributor == owner
}
