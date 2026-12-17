package mfapostgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// AdminMFAResetApprovalObservation is immutable native row correlation, not an
// approval bearer, present permission or evidence that reservation committed.
// Zero denies. It retains no Work, transaction, session, CSRF or credential.
// Use only during the original reset invocation; a new invocation must observe
// again. Every error from this file must abort the owning native transaction.
type AdminMFAResetApprovalObservation struct {
	state *adminMFAResetApprovalObservationState
}

type adminMFAResetApprovalObservationState struct {
	original    adminMFAResetApprovalOriginal
	reset       identity.Command
	capture     identity.Command
	fingerprint [32]byte
	generation  uint64
}

func (AdminMFAResetApprovalObservation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.AdminMFAResetApprovalObservation(redacted)"))
}
func (AdminMFAResetApprovalObservation) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }
func (AdminMFAResetApprovalObservation) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// Approver is the original captured directory epoch, never a current lookup.
func (o AdminMFAResetApprovalObservation) Approver() identity.User {
	if o.state == nil {
		return identity.User{}
	}
	s := o.state.original.intent.Spec()
	return identity.User{TenantID: s.TenantID, ID: identity.UserID(s.ApproverID), Status: identity.StatusActive, Version: o.state.original.approverUserVersion}
}

// Authorization is the captured approver epoch that the composer must fence
// with its own separate current policy decision before any reset effects.
func (o AdminMFAResetApprovalObservation) Authorization() kernel.UserAuthorizationAdmission {
	if o.state == nil {
		return kernel.UserAuthorizationAdmission{}
	}
	s := o.state.original.intent.Spec()
	return kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID),
		SubjectID: authorization.SubjectID(s.ApproverID), PolicyNamespace: o.state.original.authorityNamespace}, Version: o.state.original.approverAuthorityVersion}
}

// CapturedAt and ValidUntil expose only original immutable validity metadata.
func (o AdminMFAResetApprovalObservation) CapturedAt() time.Time {
	if o.state == nil {
		return time.Time{}
	}
	return o.state.original.capturedAt
}
func (o AdminMFAResetApprovalObservation) ValidUntil() time.Time {
	if o.state == nil {
		return time.Time{}
	}
	return o.state.original.validUntil
}

// AdminMFAResetApprovalConsumptionField freezes only the exact proposed intent
// and opaque original reference into reset input. Anyone can construct it; it
// does not prove that an independently authenticated capture exists.
func AdminMFAResetApprovalConsumptionField(binding identity.CommandBinding, reference mfa.AdminMFAResetApprovalReference, intent mfa.AdminMFAResetIntent) (identity.FeatureField, error) {
	if reference.Validate() != nil || intent.Validate() != nil || binding.ValidateFor(adminMFAResetOperation()) != nil {
		return identity.FeatureField{}, invalidAuthority()
	}
	s := intent.Spec()
	if binding.TenantID != s.TenantID || binding.UserID != s.UserID || binding.RecordID != string(s.UserID) || binding.ActorID != s.AdministratorID ||
		binding.ActorKind != authorization.SubjectUser || binding.CommandID == reference.ID() {
		return identity.FeatureField{}, invalidAuthority()
	}
	digest, err := intent.Digest()
	if err != nil {
		return identity.FeatureField{}, err
	}
	wire, err := json.Marshal(struct {
		Domain       string
		Binding      identity.CommandBinding
		Approval     identity.CommandID
		IntentDigest [32]byte
	}{"identity-admin-mfa-reset-approval-consumption-v1", binding, reference.ID(), digest})
	if err != nil {
		return identity.FeatureField{}, invalidAuthority()
	}
	defer clear(wire)
	fieldDigest := sha256.Sum256(wire)
	return identity.FeatureField{Name: "admin.mfa.reset.approval.consumption.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: fieldDigest[:]}}, nil
}

func adminMFAResetApprovalConsumptionScope(reset identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan, reference mfa.AdminMFAResetApprovalReference, intent mfa.AdminMFAResetIntent) error {
	if registration != (kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: adminMFAResetOperation()}) {
		return invalidAuthority()
	}
	expected, err := AdminMFAResetApprovalConsumptionField(binding, reference, intent)
	if err != nil {
		return err
	}
	spec, ok := reset.Feature()
	s := intent.Spec()
	if !ok || spec.Binding != binding || spec.Operation != registration.Operation ||
		life != (kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: s.ExpectedAuthorityVersion, AfterVersion: s.ExpectedAuthorityVersion + 1}) {
		return invalidAuthority()
	}
	for _, field := range spec.Fields {
		if field.Name == expected.Name && field.Value.Kind == identity.FeatureBytes && bytes.Equal(field.Value.Bytes, expected.Value.Bytes) {
			return nil
		}
	}
	return invalidAuthority()
}

// ObserveAdminMFAResetApproval reads exactly the proposed opaque reference and
// complete approved-intent digest through this reset's original Work. The row
// alone is not authenticated approval. Stage must verify its committed capture
// before reserving it; current policy/epochs and viable recovery remain separate
// mandatory composer checks. This function performs no mutation or fallback.
func ObserveAdminMFAResetApproval(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, reset identity.Command, reference mfa.AdminMFAResetApprovalReference, intent mfa.AdminMFAResetIntent) (AdminMFAResetApprovalObservation, error) {
	var zero AdminMFAResetApprovalObservation
	if err := w.RequireFeatureCommand(ctx, owner, reset); err != nil {
		return zero, err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil {
		return zero, err
	}
	if err := adminMFAResetApprovalConsumptionScope(reset, binding, registration, life, reference, intent); err != nil {
		return zero, err
	}
	identityBinding, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return zero, err
	}
	if identityBinding != binding || fingerprint == ([32]byte{}) || generation == 0 {
		return zero, invalidAuthority()
	}
	original, err := observeOriginalAdminMFAResetApproval(ctx, adminMFAResetApprovalStore{sql: completionTOTPStore(w)}, reference, intent)
	if err != nil {
		return zero, err
	}
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return zero, identity.ForbiddenError{}
	}
	capture, err := adminMFAResetApprovalOriginalCaptureCommand(original)
	if err != nil {
		return zero, err
	}
	return AdminMFAResetApprovalObservation{state: &adminMFAResetApprovalObservationState{original: original, reset: reset, capture: capture, fingerprint: fingerprint, generation: generation}}, nil
}

func adminMFAResetApprovalOriginalCaptureCommand(original adminMFAResetApprovalOriginal) (identity.Command, error) {
	if err := original.validate(); err != nil {
		return identity.Command{}, err
	}
	s := original.intent.Spec()
	binding := identity.CommandBinding{CommandID: original.reference.ID(), RecordID: string(original.reference.ID()),
		TenantID: s.TenantID, UserID: s.UserID, ActorID: s.ApproverID, ActorKind: authorization.SubjectUser,
		OperationID: adminMFAResetApprovalOperation().OperationID, SchemaID: adminMFAResetApprovalOperation().SchemaID, SchemaVersion: 1,
		PolicyID: original.policyID, PolicyVersion: original.policyVersion, CorrelationID: string(original.reference.ID())}
	observation := AdminMFAResetApprovalObservation{state: &adminMFAResetApprovalObservationState{original: original}}
	capture := AdminMFAResetApprovalCaptureIntent{Intent: original.intent, Approver: observation.Approver(), Authorization: observation.Authorization(), ValidUntil: original.validUntil}
	field, err := AdminMFAResetApprovalCaptureField(binding, capture)
	if err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: adminMFAResetApprovalOperation(), Fields: []identity.FeatureField{field}})
}

func (o AdminMFAResetApprovalObservation) validate(reset identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, life kernel.LifecyclePlan) error {
	if o.state == nil || o.state.reset != reset || o.state.original.validate() != nil {
		return invalidAuthority()
	}
	original := o.state.original
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return identity.ForbiddenError{}
	}
	if err := adminMFAResetApprovalConsumptionScope(reset, binding, registration, life, original.reference, original.intent); err != nil {
		return err
	}
	expected, err := adminMFAResetApprovalOriginalCaptureCommand(original)
	if err != nil {
		return err
	}
	want, _ := expected.Feature()
	got, ok := o.state.capture.Feature()
	if !ok || !reflect.DeepEqual(want, got) {
		return invalidAuthority()
	}
	return nil
}

func (o AdminMFAResetApprovalObservation) requireOriginalWork(w kernel.Work, owner kernel.FeatureExecutionContributor) error {
	if o.state == nil || o.state.fingerprint == ([32]byte{}) || o.state.generation == 0 {
		return invalidAuthority()
	}
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return err
	}
	spec, ok := o.state.reset.Feature()
	if !ok || binding != spec.Binding || fingerprint != o.state.fingerprint || generation != o.state.generation {
		return invalidAuthority()
	}
	return nil
}

// StageAdminMFAResetApprovalConsumption authenticates the exact committed
// original capture using kernel-owned retained keys, then locks/rechecks the
// complete immutable native row, reads time after the lock and reserves it for
// this reset only. Exact same-command retries preserve the reservation; another
// command never inherits it. No original approver credential is used or renewed.
//
// Call after ordered current user/authority/policy and viable-recovery checks.
// Return every error to the coordinator. Nil is provisional reservation only:
// factor/session/cascade/audit/outbox/result effects still need one reset commit.
func StageAdminMFAResetApprovalConsumption(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, reset identity.Command, observation AdminMFAResetApprovalObservation) error {
	if err := w.RequireFeatureCommand(ctx, owner, reset); err != nil {
		return err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if err := observation.validate(reset, binding, registration, life); err != nil {
		return err
	}
	if err := observation.requireOriginalWork(w, owner); err != nil {
		return err
	}
	if err := w.RequireAdminMFAResetOriginalApproval(ctx, owner, reset, observation.state.capture); err != nil {
		return err
	}
	return reserveOriginalAdminMFAResetApproval(ctx, adminMFAResetApprovalStore{sql: completionTOTPStore(w)}, observation.state.original, binding)
}
