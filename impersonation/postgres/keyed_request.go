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
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// KeyedRequestCustody configures authenticated storage of the original
// request-command binding. Use a stable configuration ID and retain old
// encryption keys for as long as their mappings are recoverable. This keyring
// is independent of request lookup and credential keys; its input is copied.
type KeyedRequestCustody struct {
	ConfigurationID string
	ActiveKey       string
	Keys            map[string][]byte
}

func (KeyedRequestCustody) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedRequestCustody(redacted)"))
}

func (KeyedRequestCustody) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (KeyedRequestCustody) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// KeyedRequestService uses the existing request-key mapping and journal for
// an exact pending grant request. It never grants or issues a child session.
type KeyedRequestService struct{ keyedGrantOwner }

// keyedGrantOwner holds the shared non-issuing request-key custody. Request
// and approval select distinct operations and authenticated ciphertext domains.
type keyedGrantOwner struct {
	native          *Service
	requestKeys     kernel.RequestKeyConfig
	custody         *envelope.Service
	configurationID string
	activeKey       string
}

func (KeyedRequestService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.KeyedRequestService(redacted)"))
}

func (KeyedRequestService) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (KeyedRequestService) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// NewKeyedRequestService selects prepared request-key custody for the native
// positive-approval profile. Install the kernel request-key and preparation
// migrations before use. The constructor does not access the database.
func NewKeyedRequestService(native *Service, keys kernel.RequestKeyConfig, custody KeyedRequestCustody) (*KeyedRequestService, error) {
	owner, err := newKeyedGrantOwner(native, keys, custody)
	if err != nil {
		return nil, err
	}
	return &KeyedRequestService{keyedGrantOwner: owner}, nil
}

func newKeyedGrantOwner(native *Service, keys kernel.RequestKeyConfig, custody KeyedRequestCustody) (keyedGrantOwner, error) {
	var zero keyedGrantOwner
	if native == nil || keys.Policy.PolicyVersion != native.config.Policy.Version() ||
		!validStorageID(custody.ConfigurationID) || !validStorageID(custody.ActiveKey) ||
		len(custody.Keys) > 16 || len(custody.Keys[custody.ActiveKey]) != 32 {
		return zero, impersonation.ErrInvalidInput
	}
	for _, key := range custody.Keys {
		if len(key) != 32 || [32]byte(key) == ([32]byte{}) {
			return zero, impersonation.ErrInvalidInput
		}
	}
	local, err := keyring.New(custody.Keys)
	if err != nil {
		return zero, impersonation.ErrInvalidInput
	}
	sealer, err := envelope.NewService(local)
	if err != nil {
		return zero, impersonation.ErrInvalidInput
	}
	s := keyedGrantOwner{native: native, requestKeys: keys, custody: sealer, configurationID: custody.ConfigurationID, activeKey: custody.ActiveKey}
	if _, err := s.coordinator(&approvalPhase{service: native}); err != nil {
		return zero, impersonation.ErrInvalidInput
	}
	return s, nil
}

// Request allows only the acknowledged preparation winner to execute the
// pending grant. Exact replay rechecks current authentication, authorization
// and recovery policy, never reprepares the requested target and requester
// observations, and returns only the original receipt. A key-only retry with
// a different policy revision conflicts; native Recover instead accepts the
// complete original binding under current disclosure authority.
func (s *KeyedRequestService) Request(ctx context.Context, input KeyedRequestInput) (identity.CommandResult, error) {
	return s.request(ctx, input, nil)
}

// RequestWithAdmission runs the transport's quota check once for the current
// exact-target authorized administrator, before reading or creating the key
// mapping. The callback is synchronous, must observe its deadline and cannot
// grant impersonation authority. A denial discloses no retained result.
func (s *KeyedRequestService) RequestWithAdmission(ctx context.Context, input KeyedRequestInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if admit == nil {
		return identity.CommandResult{}, impersonation.ErrInvalidInput
	}
	return s.request(ctx, input, admit)
}

func (s *KeyedRequestService) request(ctx context.Context, input KeyedRequestInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if s == nil || s.native == nil || ctx == nil || input.Key == (identity.IdempotencyKey{}) {
		return zero, impersonation.ErrInvalidInput
	}
	n := s.native
	intent, err := keyedRequestIntent(s.configurationID, n.config.Policy, input)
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
	if err != nil || spec.UserID == input.Target {
		return zero, identity.ForbiddenError{}
	}
	scope := kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: identity.ActorID(spec.UserID),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: requestAction}
	if admit != nil {
		if err := s.authorizeQuotaAttempt(bounded, scope, input); err != nil {
			return zero, err
		}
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
	k := &keyedRequestInvocation{service: s, scope: scope, intent: intent, input: input}
	phase := &approvalPhase{service: n, keyedRequest: k}
	coordinator, err := s.coordinator(phase)
	if err != nil {
		return zero, err
	}
	feature := keyedRequestRegistration()
	caller := s.caller(scope, "identity.request-admission", requestAction, string(input.Target))
	retained, wire, err := coordinator.ResolvePreparedRequestKey(bounded, scope, input.Key, intent, caller, feature, phase)
	defer clear(wire)
	if err != nil {
		if k.failure != nil && bounded.Err() == nil {
			return zero, k.failure
		}
		return zero, err
	}
	original, err := phase.RestoreRequestKey(bounded, retained, wire)
	if err != nil {
		return zero, err
	}
	if local, err := k.local.Binding(); err == nil && local == original && k.projectionHash == sha256.Sum256(wire) {
		return n.Execute(bounded, k.local)
	}
	return s.recover(bounded, coordinator, phase, original, input)
}

func (s *KeyedRequestService) authorizeQuotaAttempt(ctx context.Context, scope kernel.RequestKeyScope, input KeyedRequestInput) error {
	// Reproduce the named user/scope policy without fabricating a journal ID.
	// The preparation and execution owners still authorize the real command.
	caller := s.caller(scope, "identity.user", string(input.Target), "")
	caller.Request.Attributes = authorization.Attributes{scopeAttribute: authorization.StringSetValue(input.Scope.Permissions())}
	if caller.Validate() != nil {
		return identity.ForbiddenError{}
	}
	return s.native.authorizeDecision(ctx, caller)
}

func (s *KeyedRequestService) recover(ctx context.Context, c *kernel.Coordinator, phase *approvalPhase, original identity.CommandBinding, input KeyedRequestInput) (identity.CommandResult, error) {
	return s.recoverGrant(ctx, c, phase, phase.keyedRequest.scope, keyedRequestRegistration(), original, input.Authentication, input.Scope)
}

func (s *keyedGrantOwner) recoverGrant(ctx context.Context, c *kernel.Coordinator, phase *approvalPhase, scope kernel.RequestKeyScope, feature kernel.FeatureRegistration, original identity.CommandBinding, auth Authentication, permissions impersonation.Scope) (identity.CommandResult, error) {
	var zero identity.CommandResult
	if err := s.native.authorize(ctx, original, permissions); err != nil {
		return zero, err
	}
	if err := s.native.requireActor(ctx, auth, original); err != nil {
		return zero, err
	}
	query := identity.RecoveryQuery{CommandID: original.CommandID, TenantID: original.TenantID, UserID: original.UserID,
		ActorID: original.ActorID, ActorKind: original.ActorKind, OperationID: original.OperationID, RecordID: original.RecordID}
	caller := s.caller(scope, "identity.user", string(original.UserID), original.CorrelationID)
	result, err := c.RecoverPreparedFeatureCommand(ctx, query, caller, feature, phase)
	if result.Outcome == identity.CommitOutcomeInvalid {
		return zero, err
	}
	if result.Binding != original || result.Validate() != nil {
		return zero, identity.ForbiddenError{}
	}
	if authErr := s.native.requireActor(ctx, auth, original); authErr != nil {
		return zero, authErr
	}
	return result, err
}

func (s *keyedGrantOwner) caller(scope kernel.RequestKeyScope, resourceType, resourceID, correlation string) authorization.DecisionContext {
	return authorization.DecisionContext{
		PolicyRevision: authorization.Revision(s.native.config.Policy.Version()), CorrelationID: correlation,
		Request: authorization.Request{
			Subject: authorization.Subject{Kind: scope.ActorKind, ID: authorization.SubjectID(scope.ActorID)},
			Action:  authorization.Action(scope.RouteID), Tenant: authorization.TenantID(scope.TenantID),
			Resource:    authorization.Resource{Type: authorization.ResourceType(resourceType), ID: authorization.ResourceID(resourceID)},
			Environment: authorization.Environment{Time: s.native.config.Session.Validation.Clock.Now().UTC()},
		},
	}
}

func (s *keyedGrantOwner) coordinator(phase *approvalPhase) (*kernel.Coordinator, error) {
	registry, err := s.native.registry(phase)
	if err != nil {
		return nil, err
	}
	return kernel.NewCoordinatorWithRequestKeys(s.native.pool, registry, s.native.config.Coordinator, s.requestKeys)
}

func keyedRequestRegistration() kernel.FeatureRegistration {
	op, _ := approvalOperation(requestAction)
	return kernel.FeatureRegistration{Contributor: approvalDescriptor, Operation: op}
}

type keyedRequestInvocation struct {
	service        *KeyedRequestService
	scope          kernel.RequestKeyScope
	intent         identity.RequestIntent
	input          KeyedRequestInput
	local          PreparedCommand
	projectionHash [32]byte
	failure        error
}

func (k *keyedRequestInvocation) prepare(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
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
	prepared, err := k.service.native.PrepareRequest(ctx, RequestInput{
		Authentication: input.Authentication, CommandID: b.Admission.CommandID,
		Target: input.Target, Scope: input.Scope, Reason: input.Reason, Duration: input.Duration, Network: input.Network,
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

func (k *keyedRequestInvocation) restore(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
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

func (k *keyedRequestInvocation) mappingContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	s := k.service
	if b.Namespace != s.requestKeys.Namespace || b.Scope != k.scope || b.Feature != keyedRequestRegistration() ||
		b.PolicyVersion != s.native.config.Policy.Version() || b.IntentDigest == ([32]byte{}) || b.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(b.Admission.CommandID)); err != nil {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	return keyedImpersonationMappingContext(b, s.configurationID, s.native.config.Policy.ID(), "identity-impersonation-keyed-request-v1")
}

func (k *keyedRequestInvocation) matchesBinding(b kernel.RequestKeyPreparationBinding, original identity.CommandBinding) bool {
	return original.ValidateFor(keyedRequestRegistration().Operation) == nil && original.CommandID == b.Admission.CommandID &&
		original.TenantID == b.Scope.TenantID && original.UserID == k.input.Target && original.ActorID == b.Scope.ActorID &&
		original.ActorKind == b.Scope.ActorKind && original.UserID != identity.UserID(original.ActorID) &&
		original.RecordID == string(original.CommandID) && original.CorrelationID == string(original.CommandID) &&
		original.PolicyID == k.service.native.config.Policy.ID() && original.PolicyVersion == b.PolicyVersion
}
