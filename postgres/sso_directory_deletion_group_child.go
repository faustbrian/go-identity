package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SSODirectoryDeletionCommittedGroupChildScope identifies one original Group
// membership child. The SSO owner derives the grant record from the exact
// mapped source and the commitment from its locked, original held batch.
// These values correlate history; they do not authorize lookup or settlement.
type SSODirectoryDeletionCommittedGroupChildScope struct {
	CommandID       identity.CommandID
	UserID          identity.UserID
	GrantRecordID   string
	BatchCommitment [32]byte
}

// Fields binds the same original child into the immutable administrator command.
// Append the returned fields before reservation, in addition to the SCIM
// pending-admission fields. No access to an original credential is required.
func (s SSODirectoryDeletionCommittedGroupChildScope) Fields() ([]identity.FeatureField, error) {
	if _, err := identity.ParseCommandID(string(s.CommandID)); err != nil || !queryScopeText(string(s.UserID)) ||
		!validDirectoryDeletionGrantRecord(s.GrantRecordID) || s.BatchCommitment == ([32]byte{}) {
		return nil, identity.InvalidInputError{Field: "directory_deletion_original_child"}
	}
	return []identity.FeatureField{
		{Name: "directory.cleanup.original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CommandID)}},
		{Name: "directory.cleanup.original-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.UserID)}},
		{Name: "directory.cleanup.original-grant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.GrantRecordID}},
		{Name: "directory.cleanup.original-batch", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.BatchCommitment[:]}},
	}, nil
}

func validDirectoryDeletionGrantRecord(record string) bool {
	if len(record) != 64 {
		return false
	}
	for i := range len(record) {
		c := record[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// SSODirectoryDeletionCommittedGroupChild recognizes the exact original
// committed Group child only during the registered human cleanup command's
// Apply and final check. The native SSO owner must independently authorize
// its administrator and lock the pending SCIM admission and held generation.
// The returned original receipt is for the native successor calculation, not
// for detached disclosure. Rejection poisons Work. This method neither runs
// nor recovers the child and opens no independent transaction.
func (w Work) SSODirectoryDeletionCommittedGroupChild(ctx context.Context, owner FeatureExecutionContributor, command identity.Command,
	scope SSODirectoryDeletionCommittedGroupChildScope,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	fields, err := scope.Fields()
	spec, present := command.Feature()
	if err != nil || !present || !w.matchesSSODirectoryDeletionGroupCleanup(owner, spec, scope, fields) {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(scope.CommandID))
	rows, err := w.Query(ctx, retainedCommandObservationSQL, key)
	if err != nil {
		return zero, w.fail(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, w.fail(ctx, err)
		}
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	var observed commandObservation
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.result)
	}()
	if err := observed.scan(rows.Scan); err != nil {
		return zero, w.fail(ctx, err)
	}
	if rows.Next() {
		return zero, w.fail(ctx, identity.UnavailableError{})
	}
	if err := rows.Err(); err != nil {
		return zero, w.fail(ctx, err)
	}
	result, ok := scope.committedSSOGroupResult(observed, spec.Binding)
	if !ok {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	return result, nil
}

func (w Work) matchesSSODirectoryDeletionGroupCleanup(owner FeatureExecutionContributor, spec identity.FeatureCommandSpec,
	scope SSODirectoryDeletionCommittedGroupChildScope, fields []identity.FeatureField,
) bool {
	if _, ok := owner.(FeatureCommitContributor); !ok {
		return false
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil || spec.Binding != binding || spec.Operation != registration.Operation {
		return false
	}
	want := FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.directory-sync-scim-deletion", Version: 1},
		Operation: identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync-scim-deletion",
			SchemaID: "sso-directory-sync-scim-deletion-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
			SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential},
	}
	if registration != want || w.state.subjectType != "directory_sync" || lifecycle.EventType != "sso.directory_sync.scim_deletion_reconciled.v1" ||
		lifecycle.EventIndex != 0 || lifecycle.BeforeVersion == 0 || lifecycle.AfterVersion <= lifecycle.BeforeVersion ||
		lifecycle.AfterVersion-lifecycle.BeforeVersion != 1 {
		return false
	}
	if binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) ||
		binding.CorrelationID != string(binding.CommandID) || scope.CommandID == binding.CommandID {
		return false
	}
	generation, err := identity.ParseCommandID(binding.RecordID)
	if err != nil || generation == binding.CommandID || generation == scope.CommandID {
		return false
	}
	for _, expected := range fields {
		if !slices.ContainsFunc(spec.Fields, func(field identity.FeatureField) bool {
			return field.Name == expected.Name && field.Value.Kind == expected.Value.Kind &&
				field.Value.Text == expected.Value.Text && bytes.Equal(field.Value.Bytes, expected.Value.Bytes)
		}) {
			return false
		}
	}
	return true
}

func (s SSODirectoryDeletionCommittedGroupChildScope) committedSSOGroupResult(observed commandObservation, cleanup identity.CommandBinding) (identity.CommandResult, bool) {
	var zero identity.CommandResult
	original := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.directory-sync.apply-child",
		SchemaID: "sso.directory-team-membership", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if observed.retired || observed.tenant != string(cleanup.TenantID) || observed.purpose != original.OperationID ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.resultVersion == nil || *observed.resultVersion != 1 || observed.fingerprintKeyVersion <= 0 ||
		observed.until == nil || !postgresExactTime(*observed.until) || !postgresExactTime(observed.now) {
		return zero, false
	}
	binding, operation, err := decodeObservedScope(observed.scope)
	// Preserve the existing SSO child correlation; the held batch and exact
	// generation cannot be exchanged for those of another valid child.
	correlation := sha256.Sum256(append(append([]byte("sso/postgres/directory-child/v1\x00"), cleanup.RecordID...), s.BatchCommitment[:]...))
	if err != nil || operation == nil || *operation != original || binding.ValidateFor(original) != nil ||
		binding.CommandID != s.CommandID || binding.UserID != s.UserID || binding.TenantID != cleanup.TenantID ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.RecordID != s.GrantRecordID ||
		binding.CorrelationID != hex.EncodeToString(correlation[:]) {
		return zero, false
	}
	plan, preparationOnly, err := observedCommandPlan(binding, operation, observed)
	descriptor := ContributorDescriptor{Owner: "sso/postgres", ContractID: original.SchemaID, Version: 1}
	if err != nil || preparationOnly || plan.Feature == nil || *plan.Feature != (FeatureRegistration{Contributor: descriptor, Operation: original}) ||
		plan.SubjectType != "team_membership" || plan.Lifecycle == nil || len(plan.Audits) != 1 {
		return zero, false
	}
	lifecycle, audit := *plan.Lifecycle, plan.Audits[0]
	// Role children share the operation and descriptor but have a different
	// lifecycle. Do not treat their terminal receipts as Group membership work.
	if lifecycle.EventType != "sso.directory_sync.team_membership_changed.v1" || lifecycle.EventIndex != 0 ||
		original.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) != nil ||
		audit.EventType != original.OperationID || audit.EventIndex != 0 || audit.SchemaVersion != 1 || !audit.Required ||
		audit.RetentionClass != "protected" || audit.RetentionPolicyVersion != 1 || audit.RequiredRecordCount != 1 || audit.BindingDigest == ([32]byte{}) {
		return zero, false
	}
	result, code, err := decodeJournalResultFailure(claimRequest{safeFields: observed.scope, feature: operation}, observed.result, *observed.class)
	if err != nil || code != 0 || result.Binding != binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		*result.Feature != (identity.FeatureReceipt{Operation: original, BeforeVersion: lifecycle.BeforeVersion, AfterVersion: lifecycle.AfterVersion}) {
		return zero, false
	}
	return result, true
}
