package identity

// scimOrganizationDeletionSteps are the steps of the SCIM connection deletion
// cascade a service actor drives for an organization deletion, in cascade
// order. Admission and settlement advance the connection's version; every
// other step leaves it unchanged.
var scimOrganizationDeletionSteps = [...]struct {
	step     string
	advances bool
}{
	{"admit", true}, {"hold-decision", false}, {"bulk-progress", false}, {"bulk-child-settle-unstarted", false},
	{"bulk-child-settle-aborted", false}, {"dispose-mappings", false}, {"dispose-external-ids", false},
	{"dispose-bulk-preparations", false}, {"dispose-standalone-preparation", false}, {"dispose-verifier", false},
	{"scim-ack", false}, {"sso-ack", false}, {"organization-ack", false}, {"audit-ack", false}, {"settle", true},
}

// SCIMConnectionOrganizationDeletionOperations returns, in cascade order, the
// exact operations a service actor runs to delete a deleted organization's
// SCIM connection through the connection deletion cascade. Each targets the
// connection as its record, with no user: admission and settlement advance
// the connection's version, and every other step records the unchanged
// version. These and only these SCIM record operations are native; a
// descriptor that differs in any field is refused. A descriptor grants no
// execution authority: the SCIM owner authorizes the service actor and
// fences the pending organization deletion in each step's Work.
func SCIMConnectionOrganizationDeletionOperations() []FeatureOperation {
	out := make([]FeatureOperation, 0, len(scimOrganizationDeletionSteps))
	for _, s := range scimOrganizationDeletionSteps {
		policy := FeatureVersionSequentialOrUnchanged
		if s.advances {
			policy = FeatureVersionSequential
		}
		out = append(out, FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.organization-deletion." + s.step,
			SchemaID: "scim-connection-delete-organization-deletion-" + s.step + "-v1", SchemaVersion: 1,
			RecordRequirement: FeatureRecordRequired, SubjectRequirement: FeatureSubjectRecord, VersionPolicy: policy})
	}
	return out
}

// scimOrganizationDeletionOperation reports whether d is exactly one of the
// SCIM organization deletion operations, and claimed whether it names one's
// operation or schema.
func scimOrganizationDeletionOperation(d FeatureOperation) (native, claimed bool) {
	for _, o := range SCIMConnectionOrganizationDeletionOperations() {
		if d == o {
			return true, true
		}
		if d.OperationID == o.OperationID || d.SchemaID == o.SchemaID {
			claimed = true
		}
	}
	return false, claimed
}
