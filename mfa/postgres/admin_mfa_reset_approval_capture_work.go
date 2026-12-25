package mfapostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// AdminMFAResetApprovalCaptureIntent is trusted native preparation input, not
// approver authentication or permission. The native session owner freezes the
// original exclusive cutoff and establishes session, CSRF and policy custody.
type AdminMFAResetApprovalCaptureIntent struct {
	Intent        mfa.AdminMFAResetIntent
	Approver      identity.User
	Authorization kernel.UserAuthorizationAdmission
	ValidUntil    time.Time
}

func (AdminMFAResetApprovalCaptureIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.AdminMFAResetApprovalCaptureIntent(redacted)"))
}

func (AdminMFAResetApprovalCaptureIntent) MarshalJSON() ([]byte, error) {
	return nil, invalidAuthority()
}

func (AdminMFAResetApprovalCaptureIntent) MarshalText() ([]byte, error) {
	return nil, invalidAuthority()
}

func adminMFAResetApprovalCaptureOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.admin-reset-approval", SchemaID: "mfa-admin-reset-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (c AdminMFAResetApprovalCaptureIntent) validate(binding identity.CommandBinding) error {
	op := adminMFAResetApprovalCaptureOperation()
	if c.Intent.Validate() != nil || binding.ValidateFor(op) != nil || binding.RecordID != string(binding.CommandID) {
		return invalidAuthority()
	}
	s := c.Intent.Spec()
	if binding.TenantID != s.TenantID || binding.UserID != s.UserID || binding.ActorID != s.ApproverID || binding.ActorKind != authorization.SubjectUser || binding.AnonymousFlowID != "" {
		return invalidAuthority()
	}
	if c.Approver.Validate(s.TenantID) != nil || c.Approver.ID != identity.UserID(s.ApproverID) || c.Approver.Status != identity.StatusActive {
		return invalidAuthority()
	}
	a := c.Authorization
	if a.Scope.Validate() != nil || len(a.Scope.PolicyNamespace) > 128 || a.Version == 0 || string(a.Scope.TenantID) != string(s.TenantID) || string(a.Scope.SubjectID) != string(s.ApproverID) || !adminMFAResetApprovalTime(c.ValidUntil) {
		return invalidAuthority()
	}
	return nil
}

// AdminMFAResetApprovalCaptureField freezes the complete native capture intent
// into the owning command. The digest is correlation, never portable approval.
// The session owner separately binds its own original cookie and CSRF custody.
func AdminMFAResetApprovalCaptureField(binding identity.CommandBinding, capture AdminMFAResetApprovalCaptureIntent) (identity.FeatureField, error) {
	if err := capture.validate(binding); err != nil {
		return identity.FeatureField{}, err
	}
	intentDigest, err := capture.Intent.Digest()
	if err != nil {
		return identity.FeatureField{}, err
	}
	a := capture.Authorization
	wire, err := json.Marshal(struct {
		Domain             string
		Binding            identity.CommandBinding
		IntentDigest       [32]byte
		Approver           identity.User
		AuthorityTenant    string
		AuthoritySubject   string
		AuthorityNamespace string
		AuthorityVersion   uint64
		ValidUntil         time.Time
	}{"identity-admin-mfa-reset-approval-capture-v1", binding, intentDigest, capture.Approver, string(a.Scope.TenantID), string(a.Scope.SubjectID), a.Scope.PolicyNamespace, a.Version, capture.ValidUntil.UTC()})
	if err != nil {
		return identity.FeatureField{}, invalidAuthority()
	}
	defer clear(wire)
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: "admin.mfa.reset.approval.capture.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

// StageAdminMFAResetApprovalCapture borrows only the exact registered owner's
// live Apply. Call after the session owner's original authentication, CSRF,
// canonical account/session locks and current policy checks. This helper checks
// actor epochs but grants no permission, opens no transaction and never commits.
// Every error must abort Work; the returned 0->1 receipt is only provisional.
// Replay and unknown commit recovery belong to the existing coordinator journal.
func StageAdminMFAResetApprovalCapture(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, capture AdminMFAResetApprovalCaptureIntent) (identity.FeatureReceipt, error) {
	deny := func(err error) (identity.FeatureReceipt, error) { return identity.FeatureReceipt{}, err }
	if ctx == nil {
		return deny(invalidAuthority())
	}
	if err := identity.CallerCause(ctx); err != nil {
		return deny(err)
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return deny(err)
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return deny(err)
	}
	if err := adminMFAResetApprovalCaptureScope(command, binding, feature, life, capture); err != nil {
		return deny(err)
	}
	store := adminMFAResetApprovalStore{sql: completionTOTPStore(w)}
	// The native session owner already holds canonical user/session fences.
	// Recheck the exact user row, rather than treating a credential's user epoch
	// as the identity directory's independent aggregate record version.
	var status, rawVersion string
	err = store.sql.query(ctx, `SELECT status,version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR SHARE`, []any{string(capture.Approver.TenantID), string(capture.Approver.ID)}, &status, &rawVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return deny(identity.ForbiddenError{})
	}
	if err != nil {
		return deny(attemptStoreError(ctx, err))
	}
	version, err := strconv.ParseUint(rawVersion, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != rawVersion {
		return deny(identity.UnavailableError{})
	}
	if status != string(identity.StatusActive) || version != capture.Approver.Version {
		return deny(identity.ForbiddenError{})
	}
	if err := w.RequireActiveActorAuthorization(ctx, owner, capture.Authorization); err != nil {
		return deny(err)
	}
	// Database time is read after every potentially blocking fence. The frozen
	// original deadline is never derived again from this later clock reading.
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return deny(err)
	}
	original, err := adminMFAResetApprovalCaptureOriginal(binding, capture, now)
	if err != nil {
		return deny(err)
	}
	if err := insertAdminMFAResetApprovalCapture(ctx, store, original); err != nil {
		return deny(err)
	}
	return identity.FeatureReceipt{Operation: feature.Operation, AfterVersion: 1}, nil
}

func adminMFAResetApprovalCaptureScope(command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, capture AdminMFAResetApprovalCaptureIntent) error {
	op := adminMFAResetApprovalCaptureOperation()
	if feature.Operation != op || feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || life != (kernel.LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}) {
		return invalidAuthority()
	}
	expected, err := AdminMFAResetApprovalCaptureField(binding, capture)
	if err != nil {
		return err
	}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != op {
		return invalidAuthority()
	}
	var matches int
	for _, field := range spec.Fields {
		if field.Name == expected.Name {
			value := field.Value
			if !bytes.Equal(value.Bytes, expected.Value.Bytes) {
				return invalidAuthority()
			}
			if value.Kind != identity.FeatureBytes || value.Text != "" || value.Uint64 != 0 || value.Int64 != 0 || value.Bool || value.Time != (time.Time{}) {
				return invalidAuthority()
			}
			matches++
		}
	}
	if matches != 1 {
		return invalidAuthority()
	}
	return nil
}

func adminMFAResetApprovalCaptureOriginal(binding identity.CommandBinding, capture AdminMFAResetApprovalCaptureIntent, now time.Time) (adminMFAResetApprovalOriginal, error) {
	if capture.validate(binding) != nil || !adminMFAResetApprovalTime(now) || !now.Before(capture.ValidUntil) {
		return adminMFAResetApprovalOriginal{}, identity.ForbiddenError{}
	}
	reference, err := mfa.ParseAdminMFAResetApprovalReference(string(binding.CommandID))
	if err != nil {
		return adminMFAResetApprovalOriginal{}, err
	}
	o := adminMFAResetApprovalOriginal{reference: reference, intent: capture.Intent, policyID: binding.PolicyID, policyVersion: binding.PolicyVersion, authorityNamespace: capture.Authorization.Scope.PolicyNamespace, approverUserVersion: capture.Approver.Version, approverAuthorityVersion: capture.Authorization.Version, capturedAt: now.UTC(), validUntil: capture.ValidUntil.UTC()}
	if err := o.validate(); err != nil {
		return adminMFAResetApprovalOriginal{}, err
	}
	return o, nil
}

func insertAdminMFAResetApprovalCapture(ctx context.Context, store adminMFAResetApprovalStore, original adminMFAResetApprovalOriginal) error {
	if err := adminMFAResetApprovalStoreReady(ctx, store); err != nil {
		return err
	}
	args, err := original.args()
	if err != nil {
		return err
	}
	n, err := store.sql.exec(ctx, adminMFAResetApprovalInsertSQL, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	// A duplicate is not a new 0->1 transition. Existing command recovery must
	// resolve its journal instead of restaging or adopting a retained approval.
	if n != 1 {
		return identity.ConflictError{CommandID: original.reference.ID()}
	}
	reserved, err := lockOriginalAdminMFAResetApproval(ctx, store, original)
	if err != nil {
		return err
	}
	if reserved != nil {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}
