package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"math"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func adminMFARecoveryIssueOriginalCaptureOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.admin-recovery-issue-approval", SchemaID: "mfa-admin-recovery-issue-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func adminMFARecoveryIssueCaptureClaimed(b identity.CommandBinding) bool {
	op := adminMFARecoveryIssueOriginalCaptureOperation()
	return b.OperationID == op.OperationID || b.SchemaID == op.SchemaID
}

func validAdminMFARecoveryIssueCaptureDeclaration(b identity.CommandBinding, p CommandPlan) bool {
	return b.ValidateFor(adminMFARecoveryIssueOriginalCaptureOperation()) == nil &&
		b.ActorKind == authorization.SubjectUser && b.ActorID != identity.ActorID(b.UserID) &&
		b.RecordID == string(b.CommandID) && b.CorrelationID == string(b.CommandID) &&
		validAdminMFARecoveryIssueOriginalApprovalPlan(p)
}

func adminMFARecoveryIssueOriginalIssueOperation() identity.FeatureOperation {
	return adminMFARecoveryIssueOperation()
}

func adminMFARecoveryIssueOriginalDigest(fields []identity.FeatureField, name string) ([]byte, bool) {
	var digest []byte
	for _, field := range fields {
		if field.Name != name {
			continue
		}
		value := field.Value
		if digest != nil || value.Kind != identity.FeatureBytes || len(value.Bytes) != 32 || bytes.Equal(value.Bytes, make([]byte, 32)) || value.Text != "" || value.Uint64 != 0 || value.Int64 != 0 || value.Bool || value.Time != (time.Time{}) {
			return nil, false
		}
		digest = value.Bytes
	}
	return digest, digest != nil
}

// Current issuance has its own separately reviewed full command/lifecycle
// schema. This historical fence checks its exact native operation, target and
// typed-intent digest without assigning issuance a capture/reset lifecycle.
func adminMFARecoveryIssueOriginalIssueCommand(issue identity.Command) (identity.FeatureCommandSpec, bool) {
	spec, ok := issue.Feature()
	op := adminMFARecoveryIssueOriginalIssueOperation()
	b := spec.Binding
	if !ok || spec.Operation != op || b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.UserID) {
		return identity.FeatureCommandSpec{}, false
	}
	if _, ok := adminMFARecoveryIssueOriginalDigest(spec.Fields, "admin.mfa.recovery.issue.intent.digest"); !ok {
		return identity.FeatureCommandSpec{}, false
	}
	return spec, true
}

func adminMFARecoveryIssueOriginalCaptureCommand(issue, capture identity.Command) (identity.FeatureCommandSpec, bool) {
	current, ok := adminMFARecoveryIssueOriginalIssueCommand(issue)
	if !ok {
		return identity.FeatureCommandSpec{}, false
	}
	spec, ok := capture.Feature()
	op := adminMFARecoveryIssueOriginalCaptureOperation()
	b, issuing := spec.Binding, current.Binding
	if !ok || spec.Operation != op || b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || b.RecordID != string(b.CommandID) || b.CorrelationID != string(b.CommandID) || b.CommandID == issuing.CommandID || b.TenantID != issuing.TenantID || b.UserID != issuing.UserID || b.PolicyID != issuing.PolicyID || b.PolicyVersion != issuing.PolicyVersion || b.ActorID == issuing.ActorID || b.ActorID == identity.ActorID(issuing.UserID) || len(spec.Fields) != 2 {
		return identity.FeatureCommandSpec{}, false
	}
	// This capture profile has digest-only structural fields. No retained raw
	// browser or factor credential may silently join the closed capture schema.
	_, session := capture.SessionToken()
	_, preauth := capture.PreAuthCookie()
	_, code := capture.OneTimeCode()
	_, recovery := capture.RecoveryCode()
	if session || preauth || code || recovery {
		return identity.FeatureCommandSpec{}, false
	}
	intent, intentOK := adminMFARecoveryIssueOriginalDigest(spec.Fields, "admin.mfa.recovery.issue.intent.digest")
	issuingIntent, _ := adminMFARecoveryIssueOriginalDigest(current.Fields, "admin.mfa.recovery.issue.intent.digest")
	_, captureOK := adminMFARecoveryIssueOriginalDigest(spec.Fields, "admin.mfa.recovery.issue.approval.capture.digest")
	if !intentOK || !captureOK || !bytes.Equal(intent, issuingIntent) {
		return identity.FeatureCommandSpec{}, false
	}
	return spec, true
}

// RequireAdminMFARecoveryIssueOriginalApproval authenticates one original
// separately committed issuance-only approval capture during this issue owner's
// exact Apply. The existing bounded retained claim/journal reader and owning
// coordinator's retained fingerprint key authenticate the full original capture.
// Reset approvals, pending/unknown outcomes and current replacement keys cannot
// substitute. It neither recaptures approval nor creates a transaction or query
// of approval storage, and never changes the current command's scope.
//
// The native owner must reconstruct capture from its exact retained row, compare
// the typed issuance intent/approver, enforce the undisclosed original exclusive
// cutoff at database time, and reserve that row for this issue in the same Work.
// The two digest fields do not disclose the cutoff, so this journal fence cannot
// check or renew it. Current approver/admin epochs, policy, channel verification,
// original reset commitment and actual issuance are separate required owners.
func (w Work) RequireAdminMFARecoveryIssueOriginalApproval(ctx context.Context, owner FeatureExecutionContributor, issue, capture identity.Command) error {
	if err := w.RequireFeatureCommand(ctx, owner, issue); err != nil {
		return err
	}
	b, registration, _, err := w.FeatureScope(owner)
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	current, currentOK := adminMFARecoveryIssueOriginalIssueCommand(issue)
	original, originalOK := adminMFARecoveryIssueOriginalCaptureCommand(issue, capture)
	if err != nil || !currentOK || !originalOK || b != current.Binding || registration != (FeatureRegistration{Contributor: native, Operation: adminMFARecoveryIssueOriginalIssueOperation()}) || w.state.execution == nil || w.state.execution.coordinator == nil || !w.state.execution.coordinator.owns(w) {
		return w.fail(ctx, invalidWork())
	}
	// Reuse the actual primary-key-bounded retained native reader, not a second
	// approval query/reader or a new interpretation of journal retention.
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
	//glippy:ignore callee-drops-context -- This closed approval uses the pure feature codec, not the OAuth callback codecs; cancellation is checked below.
	if err := validateAdminMFARecoveryIssueOriginalApproval(issue, capture, observed, key); err != nil {
		return w.fail(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return w.fail(ctx, err)
	}
	return nil
}

func validateAdminMFARecoveryIssueOriginalApproval(issue, capture identity.Command, observed commandObservation, key [32]byte) error {
	deny := identity.ForbiddenError{}
	spec, valid := adminMFARecoveryIssueOriginalCaptureCommand(issue, capture)
	if !valid || key == ([32]byte{}) || observed.tenant != string(spec.Binding.TenantID) || observed.purpose != spec.Binding.OperationID || observed.retired || observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" || observed.preparationProfile != nil || observed.declaration != nil || observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > math.MaxUint32 {
		return deny
	}
	claim, err := prepareClaim(capture, key)
	if err != nil {
		return deny
	}
	fingerprint := claimFingerprint(key, claim.canonical)
	if !bytes.Equal(claim.safeFields, observed.scope) || !hmac.Equal(fingerprint[:], observed.fingerprint) {
		return deny
	}
	plan, err := decodeFeaturePlan(spec.Binding, fingerprint, observed.plan)
	if err != nil || !validAdminMFARecoveryIssueOriginalApprovalPlan(plan) {
		return deny
	}
	b := spec.Binding
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	result, err := commandReceipt(query, observed, nil)
	if err != nil || result.Binding != b || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || *result.Feature != (identity.FeatureReceipt{Operation: spec.Operation, AfterVersion: 1}) || result.AuditEventID == "" {
		return deny
	}
	return nil
}

func validAdminMFARecoveryIssueOriginalApprovalPlan(p CommandPlan) bool {
	native := ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
	registration := FeatureRegistration{Contributor: native, Operation: adminMFARecoveryIssueOriginalCaptureOperation()}
	life := LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}
	if len(p.Audits) != 1 {
		return false
	}
	audit := p.Audits[0]
	if audit.EventType != registration.Operation.OperationID || audit.SchemaVersion != 1 || audit.EventIndex != 0 || audit.BindingDigest == ([32]byte{}) || audit.RetentionClass != "protected" || audit.RetentionPolicyVersion == 0 || !audit.Required || audit.RequiredRecordCount != 1 || audit.MaxRecordBytes != 16384 || audit.MaxAggregateBytes != 16384 {
		return false
	}
	want := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, native,
	}, Feature: &registration, SubjectType: "mfa_recovery_issue_approval", Lifecycle: &life, Audits: []AuditPlan{audit}, Digest: p.Digest}
	return reflect.DeepEqual(p, want)
}
