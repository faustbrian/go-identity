package impersonationpostgres

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// KeyedDirectStartInput requests an initial grant, not a transition of an
// existing grant. The selected native policy supplies the approval mode.
type KeyedDirectStartInput struct {
	Authentication Authentication
	Target         identity.UserID
	Scope          impersonation.Scope
	Reason         impersonation.Reason
	Duration       time.Duration
	Network        string
	Key            identity.IdempotencyKey
}

func (KeyedDirectStartInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedDirectStartInput(redacted)"))
}

func (KeyedDirectStartInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (KeyedDirectStartInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type keyedDirectStartInvocation struct {
	service        *KeyedStartService
	input          KeyedDirectStartInput
	scope          kernel.RequestKeyScope
	intent         identity.RequestIntent
	prepared       PreparedActivation
	projectionHash [32]byte
	failure        error
}

// AllowsDirectActivation reports whether this keyed owner is configured with
// the explicit no-approval profile. It conveys no per-request authority.
func (s *KeyedStartService) AllowsDirectActivation() bool {
	return s != nil && s.native.AllowsDirectActivation()
}

// StartWithoutApproval creates one active marked child only on the explicitly
// selected direct policy. As with approved Start, the original acknowledged
// invocation alone can execute and disclose the bearer and stop synchronizer.
func (s *KeyedStartService) StartWithoutApproval(ctx context.Context, input KeyedDirectStartInput) (StoppableActivationResult, error) {
	return s.startWithoutApproval(ctx, input, nil)
}

// StartWithoutApprovalWithAdmission calls the transport quota after current
// exact-target authorization and before any retained key or receipt is read.
func (s *KeyedStartService) StartWithoutApprovalWithAdmission(ctx context.Context, input KeyedDirectStartInput, admit func(context.Context, identity.UserID) error) (StoppableActivationResult, error) {
	if admit == nil {
		return StoppableActivationResult{}, impersonation.ErrInvalidInput
	}
	return s.startWithoutApproval(ctx, input, admit)
}

func (s *KeyedStartService) startWithoutApproval(ctx context.Context, input KeyedDirectStartInput, admit func(context.Context, identity.UserID) error) (StoppableActivationResult, error) {
	var zero StoppableActivationResult
	if !s.AllowsDirectActivation() || ctx == nil || input.Key == (identity.IdempotencyKey{}) {
		return zero, impersonation.ErrInvalidInput
	}
	n := s.native
	intent, err := keyedGrantIntent(s.configurationID, n.config.Policy, input.Target, input.Scope, input.Reason, input.Duration)
	if err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, n.config.Coordinator.MaximumDuration)
	defer cancel()
	actor, err := authenticateActor(bounded, n.sessions, n.config.Session, n.config.CSRFKey, input.Authentication)
	if err != nil {
		return zero, startAuthenticationError(err)
	}
	spec, err := actor.observed.Session.Bindings()
	if err != nil || spec.UserID == input.Target {
		return zero, identity.ForbiddenError{}
	}
	scope := kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: startAction}
	target := n.startCaller(scope, "identity.user", string(input.Target), string(input.Target))
	target.Request.Attributes = authorization.Attributes{scopeAttribute: authorization.StringSetValue(input.Scope.Permissions())}
	if err := n.authorizeDecision(bounded, target); err != nil {
		return zero, err
	}
	if admit != nil {
		if err := actor.requireFresh(n.config.Session.Validation.Clock.Now()); err != nil {
			return zero, err
		}
		if err := checkImpersonationAdmission(bounded, spec.UserID, admit); err != nil {
			return zero, err
		}
		if err := bounded.Err(); err != nil {
			return zero, err
		}
	}
	k := &keyedDirectStartInvocation{service: s, input: input, scope: scope, intent: intent}
	phase := &approvalPhase{service: n, keyedDirectStart: k}
	coordinator, err := s.coordinator(phase)
	if err != nil {
		return zero, err
	}
	caller := n.startCaller(scope, "identity.request-admission", startAction, string(input.Target))
	retained, wire, err := coordinator.ResolvePreparedRequestKey(bounded, scope, input.Key, intent, caller, keyedStartRegistration(), phase)
	defer clear(wire)
	if err != nil {
		if k.failure != nil && bounded.Err() == nil {
			return zero, k.failure
		}
		return zero, err
	}
	original, err := k.restore(bounded, retained, wire)
	if err != nil {
		return zero, err
	}
	if local, err := k.prepared.Binding(); err == nil && local == original && k.projectionHash == sha256.Sum256(wire) {
		return n.ExecuteStoppableStart(bounded, k.prepared)
	}
	return k.recover(bounded, coordinator, phase, original)
}

func (k *keyedDirectStartInvocation) prepare(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	expected, _ := k.intent.Fields()
	actual, valid := intent.Fields()
	if !valid || !reflect.DeepEqual(expected, actual) {
		return nil, identity.ForbiddenError{}
	}
	aad, err := k.mappingContext(b)
	if err != nil {
		return nil, err
	}
	prepared, err := k.service.native.prepareDirectStart(ctx, k.input, b.Admission.CommandID)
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
	k.prepared, k.projectionHash = prepared, sha256.Sum256(wire)
	return wire, nil
}

func (k *keyedDirectStartInvocation) restore(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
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

func (k *keyedDirectStartInvocation) mappingContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	s := k.service
	if b.Namespace != s.requestKeys.Namespace || b.Scope != k.scope || b.Feature != keyedStartRegistration() ||
		b.PolicyVersion != s.native.config.Policy.Version() || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return keyedImpersonationMappingContext(b, s.configurationID, s.native.config.Policy.ID(), "identity-impersonation-keyed-direct-start-v1")
}

func (k *keyedDirectStartInvocation) matchesBinding(b kernel.RequestKeyPreparationBinding, original identity.CommandBinding) bool {
	_, _, err := activationRecoveryQuery(original)
	return err == nil && original.CommandID == b.Admission.CommandID && original.TenantID == b.Scope.TenantID &&
		original.ActorID == b.Scope.ActorID && original.ActorKind == b.Scope.ActorKind && original.UserID == k.input.Target &&
		original.PolicyID == k.service.native.config.Policy.ID() && original.PolicyVersion == b.PolicyVersion &&
		original.CorrelationID == string(original.CommandID)
}

func (k *keyedDirectStartInvocation) recover(ctx context.Context, coordinator *kernel.Coordinator, p *approvalPhase, b identity.CommandBinding) (StoppableActivationResult, error) {
	var out StoppableActivationResult
	n := k.service.native
	if err := n.authorize(ctx, b, k.input.Scope); err != nil {
		return out, err
	}
	q := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	caller := n.startCaller(k.scope, "identity.user", string(b.UserID), b.CorrelationID)
	receipt, err := coordinator.RecoverPreparedFeatureCommand(ctx, q, caller, keyedStartRegistration(), p)
	if receipt.Outcome == identity.CommitOutcomeInvalid {
		return out, err
	}
	if receipt.Binding != b || receipt.Validate() != nil {
		return out, identity.ForbiddenError{}
	}
	if authErr := n.requireActor(ctx, k.input.Authentication, b); authErr != nil {
		return out, authErr
	}
	out.Receipt = receipt
	return out, err
}
