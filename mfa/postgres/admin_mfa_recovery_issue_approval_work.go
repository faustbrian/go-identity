package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// AdminMFARecoveryIssueApprovalCaptureIntent is trusted native preparation
// metadata, not authenticated identity or permission to capture. The actual
// session owner must establish the approver's own original cookie/CSRF/freshness
// custody and current policy in this Work. The separate issuance owner must
// fence reset commitment and the approved verified channel before issuing.
type AdminMFARecoveryIssueApprovalCaptureIntent struct {
	Intent        mfa.AdminMFARecoveryIssueIntent
	Approver      identity.User
	Authorization kernel.UserAuthorizationAdmission
	ValidUntil    time.Time
}

func (c AdminMFARecoveryIssueApprovalCaptureIntent) validate(binding identity.CommandBinding) error {
	op := adminMFARecoveryIssueApprovalActorOperation()
	if c.Intent.Validate() != nil || binding.ValidateFor(op) != nil || binding.RecordID != string(binding.CommandID) || binding.CorrelationID != string(binding.CommandID) {
		return invalidAuthority()
	}
	s := c.Intent.Spec()
	if binding.TenantID != s.TenantID || binding.UserID != s.UserID || binding.ActorID != s.ApproverID || binding.ActorKind != authorization.SubjectUser || binding.CommandID == s.ResetCommandID {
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

// AdminMFARecoveryIssueApprovalCaptureField freezes structural capture metadata.
// Its digest is not independently authenticated approval. Sensitive reason and
// channel details appear only through the typed intent digest, never raw fields.
func AdminMFARecoveryIssueApprovalCaptureField(binding identity.CommandBinding, capture AdminMFARecoveryIssueApprovalCaptureIntent) (identity.FeatureField, error) {
	if err := capture.validate(binding); err != nil {
		return identity.FeatureField{}, err
	}
	digest, err := capture.Intent.Digest()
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
	}{
		Domain:             "identity-admin-mfa-recovery-issue-approval-capture-v1",
		Binding:            binding,
		IntentDigest:       digest,
		Approver:           capture.Approver,
		AuthorityTenant:    string(a.Scope.TenantID),
		AuthoritySubject:   string(a.Scope.SubjectID),
		AuthorityNamespace: a.Scope.PolicyNamespace,
		AuthorityVersion:   a.Version,
		ValidUntil:         capture.ValidUntil.UTC(),
	})
	if err != nil {
		return identity.FeatureField{}, invalidAuthority()
	}
	defer clear(wire)
	fieldDigest := sha256.Sum256(wire)
	return identity.FeatureField{Name: "admin.mfa.recovery.issue.approval.capture.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: fieldDigest[:]}}, nil
}

func adminMFARecoveryIssueApprovalCaptureScope(command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, capture AdminMFARecoveryIssueApprovalCaptureIntent) error {
	if capture.validate(binding) != nil || feature.Operation != adminMFARecoveryIssueApprovalActorOperation() || life != (kernel.LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}) {
		return invalidAuthority()
	}
	if !adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, feature, capture.Intent, capture.Approver.ID) {
		return invalidAuthority()
	}
	expected, err := AdminMFARecoveryIssueApprovalCaptureField(binding, capture)
	if err != nil {
		return err
	}
	spec, _ := command.Feature()
	if len(spec.Fields) != 2 || !adminMFARecoveryIssueApprovalHasExactField(spec.Fields, expected) {
		return invalidAuthority()
	}
	return nil
}

func adminMFARecoveryIssueApprovalHasExactField(fields []identity.FeatureField, expected identity.FeatureField) bool {
	found := false
	for _, field := range fields {
		if field.Name != expected.Name {
			continue
		}
		if found || !reflect.DeepEqual(field, expected) {
			return false
		}
		found = true
	}
	return found
}

// StageAdminMFARecoveryIssueApprovalCapture stages the distinct original row
// inside the exact registered MFA owner's live Apply. The composer must first
// authenticate the approver through the native actor source and current policy;
// this helper rechecks its actual active user and authorization epochs. It opens
// no transaction, calls no policy/session provider and grants no issue access.
// Every error must abort Work; the returned 0->1 receipt is provisional only.
func StageAdminMFARecoveryIssueApprovalCapture(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, capture AdminMFARecoveryIssueApprovalCaptureIntent) (identity.FeatureReceipt, error) {
	deny := func(err error) (identity.FeatureReceipt, error) { return identity.FeatureReceipt{}, err }
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return deny(err)
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return deny(err)
	}
	if err := adminMFARecoveryIssueApprovalCaptureScope(command, binding, feature, life, capture); err != nil {
		return deny(err)
	}
	store := adminMFARecoveryIssueApprovalStore{sql: completionTOTPStore(w)}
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
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return deny(err)
	}
	original, err := adminMFARecoveryIssueApprovalCaptureOriginal(binding, capture, now)
	if err != nil {
		return deny(err)
	}
	if err := insertAdminMFARecoveryIssueApprovalCapture(ctx, store, original); err != nil {
		return deny(err)
	}
	return identity.FeatureReceipt{Operation: feature.Operation, AfterVersion: 1}, nil
}

func adminMFARecoveryIssueApprovalCaptureOriginal(binding identity.CommandBinding, capture AdminMFARecoveryIssueApprovalCaptureIntent, now time.Time) (adminMFARecoveryIssueApprovalOriginal, error) {
	if capture.validate(binding) != nil || !adminMFAResetApprovalTime(now) || !now.Before(capture.ValidUntil) {
		return adminMFARecoveryIssueApprovalOriginal{}, identity.ForbiddenError{}
	}
	ref, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1." + string(binding.CommandID))
	if err != nil {
		return adminMFARecoveryIssueApprovalOriginal{}, err
	}
	o := adminMFARecoveryIssueApprovalOriginal{reference: ref, intent: capture.Intent, policyID: binding.PolicyID, policyVersion: binding.PolicyVersion,
		authorityNamespace: capture.Authorization.Scope.PolicyNamespace, approverUserVersion: capture.Approver.Version,
		approverAuthorityVersion: capture.Authorization.Version, capturedAt: now.UTC(), validUntil: capture.ValidUntil.UTC()}
	if err := o.validate(); err != nil {
		return adminMFARecoveryIssueApprovalOriginal{}, err
	}
	return o, nil
}

func insertAdminMFARecoveryIssueApprovalCapture(ctx context.Context, store adminMFARecoveryIssueApprovalStore, original adminMFARecoveryIssueApprovalOriginal) error {
	if err := adminMFARecoveryIssueApprovalStoreReady(ctx, store); err != nil {
		return err
	}
	args, err := original.args()
	if err != nil {
		return err
	}
	n, err := store.sql.exec(ctx, adminMFARecoveryIssueApprovalInsertSQL, args...)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	// An existing capture must resolve its journal, never produce another 0->1.
	if n != 1 {
		return identity.ConflictError{CommandID: original.reference.ID()}
	}
	reserved, err := lockOriginalAdminMFARecoveryIssueApproval(ctx, store, original)
	if err != nil {
		return err
	}
	if reserved != nil {
		return identity.ForbiddenError{}
	}
	var now time.Time
	if err := store.sql.query(ctx, `SELECT clock_timestamp()`, nil, &now); err != nil {
		return attemptStoreError(ctx, err)
	}
	if !adminMFAResetApprovalTime(now) || now.Before(original.capturedAt) || !now.Before(original.validUntil) {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

// AdminMFARecoveryIssueApprovalObservation is original row correlation, not an
// authenticated capture, approval bearer or committed reservation. It retains
// no Work, credential or session. A new invocation must observe again. Every
// error from these phases must abort the owning native transaction.
type AdminMFARecoveryIssueApprovalObservation struct {
	state *adminMFARecoveryIssueApprovalObservationState
}
type adminMFARecoveryIssueApprovalObservationState struct {
	original    adminMFARecoveryIssueApprovalOriginal
	issue       identity.Command
	capture     identity.Command
	fingerprint [32]byte
	generation  uint64
}

// Approver returns the historical captured directory epoch, not current state.
func (o AdminMFARecoveryIssueApprovalObservation) Approver() identity.User {
	if o.state == nil {
		return identity.User{}
	}
	s := o.state.original.intent.Spec()
	return identity.User{TenantID: s.TenantID, ID: identity.UserID(s.ApproverID), Status: identity.StatusActive, Version: o.state.original.approverUserVersion}
}

// Authorization returns original scope/version; native Work must fence it now.
func (o AdminMFARecoveryIssueApprovalObservation) Authorization() kernel.UserAuthorizationAdmission {
	if o.state == nil {
		return kernel.UserAuthorizationAdmission{}
	}
	s := o.state.original.intent.Spec()
	return kernel.UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: authorization.TenantID(s.TenantID), SubjectID: authorization.SubjectID(s.ApproverID), PolicyNamespace: o.state.original.authorityNamespace}, Version: o.state.original.approverAuthorityVersion}
}

func (o AdminMFARecoveryIssueApprovalObservation) CapturedAt() time.Time {
	if o.state == nil {
		return time.Time{}
	}
	return o.state.original.capturedAt
}
func (o AdminMFARecoveryIssueApprovalObservation) ValidUntil() time.Time {
	if o.state == nil {
		return time.Time{}
	}
	return o.state.original.validUntil
}

// AdminMFARecoveryIssueApprovalConsumptionField freezes only the proposed exact
// issue/reference. Construction is not evidence that genuine capture exists.
func AdminMFARecoveryIssueApprovalConsumptionField(binding identity.CommandBinding, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) (identity.FeatureField, error) {
	if reference.Validate() != nil || intent.Validate() != nil || binding.ValidateFor(adminMFARecoveryIssueActorOperation()) != nil {
		return identity.FeatureField{}, invalidAuthority()
	}
	s := intent.Spec()
	if binding.TenantID != s.TenantID || binding.UserID != s.UserID || binding.RecordID != string(s.UserID) || binding.ActorID != s.AdministratorID || binding.ActorKind != authorization.SubjectUser || binding.CommandID == reference.ID() || binding.CommandID == s.ResetCommandID {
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
	}{Domain: "identity-admin-mfa-recovery-issue-approval-consumption-v1", Binding: binding, Approval: reference.ID(), IntentDigest: digest})
	if err != nil {
		return identity.FeatureField{}, invalidAuthority()
	}
	defer clear(wire)
	fieldDigest := sha256.Sum256(wire)
	return identity.FeatureField{Name: "admin.mfa.recovery.issue.approval.consumption.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: fieldDigest[:]}}, nil
}

func adminMFARecoveryIssueApprovalConsumptionScope(issue identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) error {
	if registration.Operation != adminMFARecoveryIssueActorOperation() || !adminMFARecoveryIssueActorTOTPScopeMatches(issue, binding, registration, intent, identity.UserID(binding.ActorID)) {
		return invalidAuthority()
	}
	expected, err := AdminMFARecoveryIssueApprovalConsumptionField(binding, reference, intent)
	if err != nil {
		return err
	}
	spec, _ := issue.Feature()
	if !adminMFARecoveryIssueApprovalHasExactField(spec.Fields, expected) {
		return invalidAuthority()
	}
	return nil
}

// ObserveAdminMFARecoveryIssueApproval reads only the original reference and
// complete approved intent, without locking or consuming it. The row does not
// authenticate capture. Stage below must prove its committed original journal
// and current approver authority before reserving it in this same issue Work.
func ObserveAdminMFARecoveryIssueApproval(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, issue identity.Command, reference mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) (AdminMFARecoveryIssueApprovalObservation, error) {
	var zero AdminMFARecoveryIssueApprovalObservation
	if err := w.RequireFeatureCommand(ctx, owner, issue); err != nil {
		return zero, err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil {
		return zero, err
	}
	if err := adminMFARecoveryIssueApprovalConsumptionScope(issue, binding, registration, reference, intent); err != nil {
		return zero, err
	}
	identityBinding, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return zero, err
	}
	if identityBinding != binding || fingerprint == ([32]byte{}) || generation == 0 {
		return zero, invalidAuthority()
	}
	original, err := observeOriginalAdminMFARecoveryIssueApproval(ctx, adminMFARecoveryIssueApprovalStore{sql: completionTOTPStore(w)}, reference, intent)
	if err != nil {
		return zero, err
	}
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return zero, identity.ForbiddenError{}
	}
	capture, err := adminMFARecoveryIssueApprovalOriginalCaptureCommand(original)
	if err != nil {
		return zero, err
	}
	return AdminMFARecoveryIssueApprovalObservation{state: &adminMFARecoveryIssueApprovalObservationState{original: original, issue: issue, capture: capture, fingerprint: fingerprint, generation: generation}}, nil
}

func adminMFARecoveryIssueApprovalOriginalCaptureCommand(original adminMFARecoveryIssueApprovalOriginal) (identity.Command, error) {
	if err := original.validate(); err != nil {
		return identity.Command{}, err
	}
	s := original.intent.Spec()
	op := adminMFARecoveryIssueApprovalActorOperation()
	binding := identity.CommandBinding{CommandID: original.reference.ID(), RecordID: string(original.reference.ID()), CorrelationID: string(original.reference.ID()),
		TenantID: s.TenantID, UserID: s.UserID, ActorID: s.ApproverID, ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: original.policyID, PolicyVersion: original.policyVersion}
	observation := AdminMFARecoveryIssueApprovalObservation{state: &adminMFARecoveryIssueApprovalObservationState{original: original}}
	capture := AdminMFARecoveryIssueApprovalCaptureIntent{Intent: original.intent, Approver: observation.Approver(), Authorization: observation.Authorization(), ValidUntil: original.validUntil}
	captureField, err := AdminMFARecoveryIssueApprovalCaptureField(binding, capture)
	if err != nil {
		return identity.Command{}, err
	}
	actorField, err := AdminMFARecoveryIssueActorIntentField(original.intent)
	if err != nil {
		return identity.Command{}, err
	}
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{actorField, captureField}})
}

func (o AdminMFARecoveryIssueApprovalObservation) validate(issue identity.Command, binding identity.CommandBinding, registration kernel.FeatureRegistration) error {
	if o.state == nil || o.state.issue != issue || o.state.original.validate() != nil {
		return invalidAuthority()
	}
	original := o.state.original
	if original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return identity.ForbiddenError{}
	}
	if err := adminMFARecoveryIssueApprovalConsumptionScope(issue, binding, registration, original.reference, original.intent); err != nil {
		return err
	}
	expected, err := adminMFARecoveryIssueApprovalOriginalCaptureCommand(original)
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

func (o AdminMFARecoveryIssueApprovalObservation) requireOriginalWork(w kernel.Work, owner kernel.FeatureExecutionContributor) error {
	if o.state == nil || o.state.fingerprint == ([32]byte{}) || o.state.generation == 0 {
		return invalidAuthority()
	}
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return err
	}
	spec, ok := o.state.issue.Feature()
	if !ok || binding != spec.Binding || fingerprint != o.state.fingerprint || generation != o.state.generation {
		return invalidAuthority()
	}
	return nil
}

// StageAdminMFARecoveryIssueApprovalConsumption requires the exact kernel-owned
// committed capture proof and distinct approver current user/authorization fence
// before the native original row lock, post-wait time check and one-command
// reservation. These are concrete Work dependencies, not caller assertions or
// injectable probes. They intentionally do not reuse reset-only approval proof.
//
// The kernel owner must integrate both named methods before this donor builds.
// The composer separately owns fresh administrator/CSRF/current policy, genuine
// approval capture, committed reset/channel checks and final issuance effects.
// Acquire required cross-subject/session write fences in canonical order before
// these shared approver/journal fences; do not upgrade shared locks afterwards.
// Every error aborts Work; nil is provisional reservation, never issued material.
func StageAdminMFARecoveryIssueApprovalConsumption(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, issue identity.Command, observation AdminMFARecoveryIssueApprovalObservation) error {
	if err := w.RequireFeatureCommand(ctx, owner, issue); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if err := observation.validate(issue, binding, registration); err != nil {
		return err
	}
	if err := observation.requireOriginalWork(w, owner); err != nil {
		return err
	}
	if err := w.RequireAdminMFARecoveryIssueOriginalApproval(ctx, owner, issue, observation.state.capture); err != nil {
		return err
	}
	if err := w.RequireAdminMFARecoveryIssueApproverAuthority(ctx, owner, issue, observation.state.capture, observation.Approver(), observation.Authorization()); err != nil {
		return err
	}
	return reserveOriginalAdminMFARecoveryIssueApproval(ctx, adminMFARecoveryIssueApprovalStore{sql: completionTOTPStore(w)}, observation.state.original, binding)
}

func observeOriginalAdminMFARecoveryIssueApproval(ctx context.Context, store adminMFARecoveryIssueApprovalStore, ref mfa.AdminMFARecoveryIssueApprovalReference, intent mfa.AdminMFARecoveryIssueIntent) (adminMFARecoveryIssueApprovalOriginal, error) {
	var zero adminMFARecoveryIssueApprovalOriginal
	if err := adminMFARecoveryIssueApprovalStoreReady(ctx, store); err != nil {
		return zero, err
	}
	digest, err := intent.Digest()
	if err != nil || ref.Validate() != nil {
		return zero, invalidAuthority()
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(ref.ID()))
	if err != nil || len(id) != 16 {
		return zero, invalidAuthority()
	}
	s := intent.Spec()
	resetID, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.ResetCommandID))
	args := []any{string(s.TenantID), id, string(s.UserID), string(s.AdministratorID), string(s.ApproverID), resetID,
		strconv.FormatUint(s.ResetFactorAuthorityVersion, 10), string(s.ResetCascadeID), strconv.FormatUint(s.ResetCascadeGeneration, 10),
		string(s.IdentifierKind), string(s.IdentifierID), strconv.FormatUint(s.IdentifierVersion, 10), strconv.FormatUint(s.VerificationVersion, 10), digest[:]}
	out := adminMFARecoveryIssueApprovalOriginal{reference: ref, intent: intent}
	var policyVersion, userVersion, authorityVersion string
	err = store.sql.query(ctx, adminMFARecoveryIssueApprovalObserveSQL, args,
		&out.policyID, &policyVersion, &out.authorityNamespace, &userVersion, &authorityVersion, &out.capturedAt, &out.validUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, attemptStoreError(ctx, err)
	}
	versions := []struct {
		raw string
		out *uint64
	}{{policyVersion, &out.policyVersion}, {userVersion, &out.approverUserVersion}, {authorityVersion, &out.approverAuthorityVersion}}
	for _, version := range versions {
		value, err := strconv.ParseUint(version.raw, 10, 64)
		if err != nil || value == 0 || strconv.FormatUint(value, 10) != version.raw {
			return zero, identity.UnavailableError{}
		}
		*version.out = value
	}
	if out.validate() != nil {
		return zero, identity.UnavailableError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	return out, nil
}

// Exact primary-key scope plus all original issuance intent bindings; no
// reservation projection, historical replacement selection or authority claim.
const adminMFARecoveryIssueApprovalObserveSQL = `SELECT policy_id,policy_version::text,authority_namespace,
approver_user_version::text,approver_authority_version::text,captured_at,valid_until
FROM identity_mfa.admin_recovery_issue_approvals WHERE tenant_id=$1 AND approval_id=$2
AND user_id=$3 AND administrator_id=$4 AND approver_id=$5 AND reset_command_id=$6
AND reset_factor_authority_version=$7::numeric AND reset_cascade_id=$8 AND reset_cascade_generation=$9::numeric
AND identifier_kind=$10 AND identifier_id=$11 AND identifier_version=$12::numeric AND verification_version=$13::numeric AND intent_digest=$14`

func (AdminMFARecoveryIssueApprovalCaptureIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.AdminMFARecoveryIssueApprovalCaptureIntent(redacted)"))
}
func (AdminMFARecoveryIssueApprovalCaptureIntent) MarshalJSON() ([]byte, error) {
	return nil, invalidAuthority()
}
func (AdminMFARecoveryIssueApprovalCaptureIntent) MarshalText() ([]byte, error) {
	return nil, invalidAuthority()
}
func (AdminMFARecoveryIssueApprovalCaptureIntent) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.AdminMFARecoveryIssueApprovalCaptureIntent(redacted)")
}
func (AdminMFARecoveryIssueApprovalObservation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.AdminMFARecoveryIssueApprovalObservation(redacted)"))
}
func (AdminMFARecoveryIssueApprovalObservation) MarshalJSON() ([]byte, error) {
	return nil, invalidAuthority()
}
func (AdminMFARecoveryIssueApprovalObservation) MarshalText() ([]byte, error) {
	return nil, invalidAuthority()
}
func (AdminMFARecoveryIssueApprovalObservation) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.AdminMFARecoveryIssueApprovalObservation(redacted)")
}
