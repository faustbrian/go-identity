package impersonationpostgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// KeyedApprovalCustody selects the approval mapping's retained encryption
// keys and stable configuration identity, independently of request and Start.
type KeyedApprovalCustody KeyedRequestCustody

func (KeyedApprovalCustody) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedApprovalCustody(redacted)"))
}
func (KeyedApprovalCustody) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (KeyedApprovalCustody) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// KeyedApprovalInput supplies the original ordinary reviewer and one exact
// decision. ExpectedVersion belongs to that decision, even on later retries.
type KeyedApprovalInput struct {
	Authentication  Authentication
	GrantID         impersonation.GrantID
	ExpectedVersion uint64
	Reason          impersonation.Reason
	Network         string
	Key             identity.IdempotencyKey
}

func (KeyedApprovalInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedApprovalInput(redacted)"))
}
func (KeyedApprovalInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (KeyedApprovalInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// KeyedApprovalService uses the existing request-key store and native journal
// to record or recover one distinct approval. It cannot start impersonation.
type KeyedApprovalService struct{ keyedGrantOwner }

func (KeyedApprovalService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedApprovalService(redacted)"))
}
func (KeyedApprovalService) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (KeyedApprovalService) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// NewKeyedApprovalService requires the same kernel preparation history as
// keyed Request and the selected native positive-approval profile. It does no I/O.
func NewKeyedApprovalService(native *Service, keys kernel.RequestKeyConfig, custody KeyedApprovalCustody) (*KeyedApprovalService, error) {
	owner, err := newKeyedGrantOwner(native, keys, KeyedRequestCustody(custody))
	if err != nil {
		return nil, err
	}
	return &KeyedApprovalService{keyedGrantOwner: owner}, nil
}

// RequiredApprovals returns the immutable selected positive quorum for this
// owner. Transport composition must match it before projecting approval status.
// Nil or zero services return zero; this method authorizes no decision.
func (s *KeyedApprovalService) RequiredApprovals() int {
	if s == nil || s.native == nil {
		return 0
	}
	return s.native.config.Policy.RequiredApprovals()
}

// Approve returns the original outcome for a matching key and current named
// grant/recovery authority. Only the acknowledged preparation winner executes
// the versioned write; a retained key never invokes fresh approval admission.
func (s *KeyedApprovalService) Approve(ctx context.Context, input KeyedApprovalInput) (identity.CommandResult, error) {
	return s.approve(ctx, input, nil)
}

// ApproveWithAdmission adds one synchronous shared-quota check for the
// authenticated, named-grant authorized reviewer before any key lookup. The
// callback must honor the context and not retain its inputs.
func (s *KeyedApprovalService) ApproveWithAdmission(ctx context.Context, input KeyedApprovalInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if admit == nil {
		return identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	return s.approve(ctx, input, admit)
}

func (s *KeyedApprovalService) approve(ctx context.Context, input KeyedApprovalInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if s == nil || s.native == nil || ctx == nil || input.Key == (identity.IdempotencyKey{}) {
		return zero, impersonation.ErrInvalidInput
	}
	n := s.native
	intent, err := s.intent(input)
	if err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, n.config.Coordinator.MaximumDuration)
	defer cancel()
	actor, err := authenticateActor(bounded, n.sessions, n.config.Session, n.config.CSRFKey, input.Authentication)
	if errors.Is(err, session.ErrUnauthenticated) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, err
	}
	spec, err := actor.observed.Session.Bindings()
	if err != nil {
		return zero, identity.ForbiddenError{}
	}
	grant, _, original, err := n.observeReviewGrant(bounded, spec.TenantID, input.GrantID, spec.UserID)
	if errors.Is(err, impersonation.ErrConflict) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, err
	}
	scope := kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: identity.ActorID(spec.UserID),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: approveAction}
	permissions := original.request.Scope()
	if err := s.authorizeReview(bounded, scope, grant, permissions); err != nil {
		return zero, err
	}
	if admit != nil {
		if err := actor.requireFresh(n.config.Session.Validation.Clock.Now()); err != nil {
			return zero, err
		}
		admissionErr := checkImpersonationAdmission(bounded, spec.UserID, admit)
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		if admissionErr != nil {
			return zero, admissionErr
		}
	}
	k := &keyedApprovalInvocation{service: s, scope: scope, input: input, target: grant.target, intent: intent}
	phase := &approvalPhase{service: n, keyedApproval: k}
	coordinator, err := s.coordinator(phase)
	if err != nil {
		return zero, err
	}
	feature := keyedApprovalRegistration()
	caller := s.caller(scope, "identity.request-admission", approveAction, string(input.GrantID))
	retained, wire, err := coordinator.ResolvePreparedRequestKey(bounded, scope, input.Key, intent, caller, feature, phase)
	defer clear(wire)
	if err != nil {
		if k.failure != nil && bounded.Err() == nil {
			return zero, k.failure
		}
		return zero, err
	}
	binding, err := phase.RestoreRequestKey(bounded, retained, wire)
	if err != nil {
		return zero, err
	}
	var result identity.CommandResult
	if local, localErr := k.local.Binding(); localErr == nil && local == binding && k.projectionHash == sha256.Sum256(wire) {
		result, err = n.Execute(bounded, k.local)
	} else {
		result, err = s.recoverGrant(bounded, coordinator, phase, scope, feature, binding, input.Authentication, permissions)
	}
	if result.Outcome != identity.CommitOutcomeInvalid && (result.Binding != binding || result.Validate() != nil ||
		result.Feature == nil || result.Feature.Operation != feature.Operation ||
		result.Outcome == identity.CommitOutcomeCommitted && result.Feature.BeforeVersion != input.ExpectedVersion) {
		return zero, identity.UnavailableError{}
	}
	return result, err
}

func (s *KeyedApprovalService) authorizeReview(ctx context.Context, scope kernel.RequestKeyScope, grant grantRecord, permissions impersonation.Scope) error {
	caller := s.caller(scope, "identity.user", string(grant.target), "")
	caller.Request.Attributes = authorization.Attributes{
		scopeAttribute:           authorization.StringSetValue(permissions.Permissions()),
		"impersonation.grant-id": authorization.StringValue(string(grant.id)),
	}
	if caller.Validate() != nil {
		return identity.ForbiddenError{}
	}
	return s.native.authorizeDecision(ctx, caller)
}

func (s *KeyedApprovalService) intent(input KeyedApprovalInput) (identity.RequestIntent, error) {
	policy := s.native.config.Policy
	_, err := identity.ParseCommandID(string(input.GrantID))
	if err != nil || input.ExpectedVersion == 0 || input.ExpectedVersion > uint64(policy.RequiredApprovals()) || input.Reason.StorageText() == "" {
		return identity.RequestIntent{}, impersonation.ErrInvalidInput
	}
	reason := input.Reason.Digest()
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "impersonation.configuration-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.configurationID}},
		{Name: "impersonation.policy-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: policy.ID()}},
		{Name: "impersonation.grant-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.GrantID)}},
		{Name: "impersonation.grant-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: input.ExpectedVersion}},
		{Name: "impersonation.approval-reason", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: reason[:]}},
		{Name: "impersonation.required-approvals", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(policy.RequiredApprovals())}},
	})
}

func keyedApprovalRegistration() kernel.FeatureRegistration {
	op, _ := approvalOperation(approveAction)
	return kernel.FeatureRegistration{Contributor: approvalDescriptor, Operation: op}
}

type keyedApprovalInvocation struct {
	service        *KeyedApprovalService
	scope          kernel.RequestKeyScope
	input          KeyedApprovalInput
	target         identity.UserID
	intent         identity.RequestIntent
	local          PreparedCommand
	projectionHash [32]byte
	failure        error
}

func (k *keyedApprovalInvocation) prepare(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	expected, _ := k.intent.Fields()
	actual, valid := intent.Fields()
	if !valid || !reflect.DeepEqual(expected, actual) {
		return nil, identity.ForbiddenError{}
	}
	aad, err := k.mappingContext(b)
	if err != nil {
		return nil, err
	}
	input := k.input
	prepared, err := k.service.native.PrepareApproval(ctx, ApproveInput{
		Authentication: input.Authentication, CommandID: b.Admission.CommandID,
		GrantID: input.GrantID, ExpectedVersion: input.ExpectedVersion, Reason: input.Reason, Network: input.Network,
	})
	if err != nil {
		k.failure = err
		return nil, err
	}
	original, err := prepared.Binding()
	if err != nil || !k.matchesBinding(b, original) {
		return nil, identity.UnavailableError{}
	}
	wire, err := sealKeyedImpersonationBinding(ctx, k.service.custody, k.service.activeKey, aad, original)
	if err != nil {
		return nil, err
	}
	k.local, k.projectionHash = prepared, sha256.Sum256(wire)
	return wire, nil
}

func (k *keyedApprovalInvocation) restore(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	aad, err := k.mappingContext(b)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	original, err := openKeyedImpersonationBinding(ctx, k.service.custody, aad, wire)
	if err != nil || !k.matchesBinding(b, original) {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	return original, nil
}

func (k *keyedApprovalInvocation) mappingContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	s := k.service
	if b.Namespace != s.requestKeys.Namespace || b.Scope != k.scope || b.Feature != keyedApprovalRegistration() ||
		b.PolicyVersion != s.native.config.Policy.Version() || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil || string(b.Admission.CommandID) == string(k.input.GrantID) {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return keyedImpersonationMappingContext(b, s.configurationID, s.native.config.Policy.ID(), "identity-impersonation-keyed-approval-v1")
}

func (k *keyedApprovalInvocation) matchesBinding(b kernel.RequestKeyPreparationBinding, original identity.CommandBinding) bool {
	return original.ValidateFor(keyedApprovalRegistration().Operation) == nil && original.CommandID == b.Admission.CommandID &&
		original.TenantID == b.Scope.TenantID && original.UserID == k.target && original.ActorID == b.Scope.ActorID &&
		original.ActorKind == b.Scope.ActorKind && original.UserID != identity.UserID(original.ActorID) &&
		original.RecordID == string(k.input.GrantID) && original.RecordID != string(original.CommandID) && original.CorrelationID == string(original.CommandID) &&
		original.PolicyID == k.service.native.config.Policy.ID() && original.PolicyVersion == b.PolicyVersion
}
