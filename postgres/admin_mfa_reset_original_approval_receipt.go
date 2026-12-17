package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"math"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func adminMFAResetOriginalApprovalOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.admin-reset-approval",
		SchemaID: "mfa-admin-reset-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func adminMFAResetOriginalApprovalCommand(reset identity.CommandBinding, original identity.Command) (identity.FeatureCommandSpec, bool) {
	spec, ok := original.Feature()
	op := adminMFAResetOriginalApprovalOperation()
	b := spec.Binding
	if !ok || spec.Operation != op || b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser ||
		b.RecordID != string(b.CommandID) || b.CommandID == reset.CommandID ||
		b.TenantID != reset.TenantID || b.UserID != reset.UserID || b.PolicyID != reset.PolicyID || b.PolicyVersion != reset.PolicyVersion ||
		b.ActorID == reset.ActorID || b.ActorID == identity.ActorID(reset.UserID) || len(spec.Fields) != 1 {
		return identity.FeatureCommandSpec{}, false
	}
	field := spec.Fields[0]
	if field.Name != "admin.mfa.reset.approval.capture.digest" || field.Value.Kind != identity.FeatureBytes ||
		len(field.Value.Bytes) != 32 || bytes.Equal(field.Value.Bytes, make([]byte, 32)) {
		return identity.FeatureCommandSpec{}, false
	}
	return spec, true
}

// RequireAdminMFAResetOriginalApproval authenticates one original committed
// native approval capture command during this reset participant's exact Apply.
// It neither executes/restores capture nor queries through a second coordinator.
// The existing Work supplies the transaction and its owning coordinator's
// retained fingerprint keys; a missing historical key fails closed.
//
// The native MFA owner must reconstruct originalApproval from the retained
// opaque reference/row using AdminMFAResetApprovalCaptureField, and separately
// compare that row's complete approved intent with the reset, fence current
// actor/session/policy epochs, check original expiry and reserve this reference
// for this reset in the same Work. A successful historical lookup proves only
// exact original capture commitment, not present permission or reset success.
func (w Work) RequireAdminMFAResetOriginalApproval(ctx context.Context, owner FeatureExecutionContributor, reset identity.Command, originalApproval identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, reset); err != nil {
		return err
	}
	b, reg, life, err := w.FeatureScope(owner)
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset",
		SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	if err != nil || reg != (FeatureRegistration{Contributor: native, Operation: op}) ||
		b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.UserID) ||
		life.EventType != "factor.reset.v1" || life.EventIndex != 0 || life.BeforeVersion == 0 || life.BeforeVersion == math.MaxUint64 || life.AfterVersion != life.BeforeVersion+1 {
		return w.fail(ctx, invalidWork())
	}
	original, ok := adminMFAResetOriginalApprovalCommand(b, originalApproval)
	if !ok || w.state.execution == nil || !w.state.execution.coordinator.owns(w) {
		return w.fail(ctx, invalidWork())
	}
	observed, err := w.readAdminMFAResetOriginalApproval(ctx, original.Binding)
	if err != nil {
		return err
	}
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.result)
		clear(observed.declaration)
	}()
	if observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	key, present := w.state.execution.coordinator.keys.retained[uint32(observed.fingerprintKeyVersion)]
	if !present || key == ([32]byte{}) {
		return w.fail(ctx, identity.UnavailableError{})
	}
	//glippy:ignore callee-drops-context -- the root context only scopes prepareClaim's synchronous in-memory OAuth callback codecs (account-link, OAuth reauthentication), neither selected by this admin approval operation; ctx.Err() is rechecked right after.
	if err := validateAdminMFAResetOriginalApproval(b, originalApproval, observed, key); err != nil {
		return w.fail(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}

func (w Work) readAdminMFAResetOriginalApproval(ctx context.Context, b identity.CommandBinding) (commandObservation, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return commandObservation{}, w.fail(ctx, invalidWork())
	}
	rows, err := w.Query(ctx, adminMFAResetOriginalApprovalObservationSQL, key, string(b.TenantID), b.OperationID)
	if err != nil {
		return commandObservation{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return commandObservation{}, w.fail(ctx, err)
		}
		return commandObservation{}, w.fail(ctx, identity.ForbiddenError{})
	}
	var observed commandObservation
	var profile *int64
	err = observed.scan(func(dest ...any) error { return rows.Scan(append(dest, &profile, &observed.declaration)...) })
	if err != nil {
		return observed, w.fail(ctx, err)
	}
	if rows.Next() {
		return observed, w.fail(ctx, identity.UnavailableError{})
	}
	if err := rows.Err(); err != nil {
		return observed, w.fail(ctx, err)
	}
	// This native capture uses ordinary command admission, never an unattached
	// or generated preparation profile. Do not silently adopt another mode.
	if profile != nil || observed.declaration != nil {
		return observed, w.fail(ctx, identity.ForbiddenError{})
	}
	return observed, nil
}

func validateAdminMFAResetOriginalApproval(reset identity.CommandBinding, original identity.Command, observed commandObservation, key [32]byte) error {
	deny := identity.ForbiddenError{}
	spec, valid := adminMFAResetOriginalApprovalCommand(reset, original)
	if !valid || key == ([32]byte{}) || observed.retired || observed.state == nil || *observed.state != "committed" ||
		observed.class == nil || *observed.class != "committed" || observed.preparationProfile != nil || observed.declaration != nil ||
		observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return deny
	}
	claim, err := prepareClaim(original, key)
	if err != nil {
		return deny
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	if !bytes.Equal(claim.safeFields, observed.scope) || !hmac.Equal(fingerprint[:], observed.fingerprint) {
		return deny
	}
	plan, err := decodeFeaturePlan(spec.Binding, fingerprint, observed.plan)
	if err != nil || !validAdminMFAResetOriginalApprovalPlan(plan) {
		return deny
	}
	query := identity.RecoveryQuery{CommandID: spec.Binding.CommandID, TenantID: spec.Binding.TenantID, UserID: spec.Binding.UserID,
		ActorID: spec.Binding.ActorID, ActorKind: spec.Binding.ActorKind, OperationID: spec.Binding.OperationID, RecordID: spec.Binding.RecordID}
	result, err := commandReceipt(query, observed, nil)
	if err != nil || result.Binding != spec.Binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		*result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}) || result.AuditEventID == "" {
		return deny
	}
	return nil
}

func validAdminMFAResetOriginalApprovalPlan(p CommandPlan) bool {
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	reg := FeatureRegistration{Contributor: native, Operation: adminMFAResetOriginalApprovalOperation()}
	life := LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}
	if len(p.Audits) != 1 {
		return false
	}
	a := p.Audits[0]
	if a.EventType != reg.Operation.OperationID || a.SchemaVersion != 1 || a.EventIndex != 0 || a.BindingDigest == ([32]byte{}) ||
		a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 || !a.Required || a.RequiredRecordCount != 1 || a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 {
		return false
	}
	// Compare the entire closed declaration so newly introduced alternative
	// plan modes fail closed, rather than inheriting authority by omission.
	want := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, native,
	}, Feature: &reg, SubjectType: "mfa_reset_approval", Lifecycle: &life, Audits: []AuditPlan{a}, Digest: p.Digest}
	return reflect.DeepEqual(p, want)
}

// Both primary-key scopes are exact. Shared locks retain this original immutable
// claim/committed journal while reset reserves its native row; no history scan,
// latest-row selection, out-of-Work reader or new receipt authority is involved.
const adminMFAResetOriginalApprovalObservationSQL = `SELECT k.tenant_id::text,k.purpose,k.safe_fields,k.retired,
c.state,c.lease_until,clock_timestamp(),c.result_version,c.terminal_class,c.result,c.command_plan,k.fingerprint,k.fingerprint_key_version,
c.preparation_profile::bigint,c.preparation_declaration
FROM identity.identity_command_id_claims k JOIN identity.commands c
ON (c.command_id,c.tenant_id,c.purpose)=(k.command_id,k.tenant_id,k.purpose)
WHERE k.command_id=$1 AND k.tenant_id=$2 AND k.purpose=$3
FOR SHARE OF k,c`
