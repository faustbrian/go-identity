package postgres

import identity "github.com/faustbrian/go-identity"

// SCIMManagedReconcileGroupAddRegistration selects protected preparation of one
// mapped Group membership add or source repair. Its schema is distinct from
// the retained withdrawal schema. The original human, connection and canonical
// selected-child commitment retain the existing preparation custody/recovery;
// this registration grants no identity, organization or membership effect.
// Actual application remains with the separately admitted native SSO child.
func SCIMManagedReconcileGroupAddRegistration() FeatureRegistration {
	r := SCIMManagedReconcileApplyRegistration()
	r.Operation.SchemaID = scimManagedReconcileApplyID + ".one-group-add-v1"
	return r
}

func scimManagedReconcileApplyOperationSelected(op identity.FeatureOperation) bool {
	return op == SCIMManagedReconcileApplyRegistration().Operation || op == SCIMManagedReconcileGroupAddRegistration().Operation
}

func scimManagedReconcileApplyOperationRegistration(op identity.FeatureOperation) FeatureRegistration {
	if !scimManagedReconcileApplyOperationSelected(op) {
		return FeatureRegistration{}
	}
	return FeatureRegistration{Operation: op, Contributor: SCIMManagedReconcileApplyRegistration().Contributor}
}
