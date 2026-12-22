package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

var _ apikey.AdministrativeRevoker = (*Service)(nil)

func administrativeRevocationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/apikey", OperationID: "identity.apikey.delete", SchemaID: "apikey-delete-administrator-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

type administrativeRevocationPhase struct {
	service                  *Service
	request                  apikey.AdministrativeRevocation
	observed                 session.GetResult
	status                   identity.UserStatusRecord
	started, verified, until time.Time
	authority                apikey.ConfigurationAuthorityBinding
	retained                 bool
	before, after            apikey.Record
	beforeWire, afterWire    []byte
	intent                   identity.RequestIntent
	binding                  identity.CommandBinding
	command                  identity.Command
	fields                   []identity.FeatureField
	coordinator              *kernel.Coordinator
	registry                 *kernel.ContributorRegistry
	applied                  bool
	preparationFailure       error
}

// RevokeForUser is the explicitly selected modern USER administrator profile.
// The command's target UserID and actual human ActorID remain distinct. Current
// exact administrator target and configuration permission, original fresh bearer
// and primary actor epochs precede any key access. Suspended owners remain valid
// revoke targets; no owner credential is borrowed. The original Work atomically
// retains a terminal tombstone, epochs, audit, outbox and command effect. Matching
// retries recover status only and never reapply, reveal or generate a credential.
func (s *Service) RevokeForUser(ctx context.Context, r apikey.AdministrativeRevocation) (out identity.CommandResult, err error) {
	if s == nil {
		return out, apikey.ErrInvalid
	}
	return s.revokeForUserInConfiguration(ctx, r, s.issuanceConfiguration)
}

func (s *Service) revokeForUserInConfiguration(ctx context.Context, r apikey.AdministrativeRevocation, configuration apikey.Configuration) (out identity.CommandResult, err error) {
	if s == nil || s.config == nil || ctx == nil || r.Validate() != nil || s.organizationID != "" {
		return out, apikey.ErrInvalid
	}
	if configuration.Validate() != nil || configuration != s.issuanceConfiguration && configuration != s.config().LegacyConfiguration {
		return out, apikey.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	var p *administrativeRevocationPhase
	defer func() {
		if recover() != nil {
			out = identity.CommandResult{}
			err = identity.UnavailableError{}
			if p != nil && p.binding.CommandID != "" {
				err = identity.UnknownCommitError{CommandID: p.binding.CommandID}
			}
		}
	}()
	p, err = s.withConfiguration(configuration).administrativeRevocationAdmission(ctx, r)
	if err != nil {
		return out, err
	}
	p.coordinator, p.registry, err = s.compose(p)
	if err != nil {
		return out, nativeError(ctx, err)
	}
	actor, _ := p.observed.Session.Bindings()
	op := administrativeRevocationOperation()
	scope := kernel.RequestKeyScope{TenantID: r.Authentication.TenantID, ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	caller := s.decision(scope.TenantID, actor.UserID, op.OperationID, "identity.request-admission", op.OperationID, r.CorrelationID)
	feature := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}
	bound, wire, err := p.coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, p.intent, caller, feature, p)
	defer clear(wire)
	if err != nil {
		if p.preparationFailure != nil {
			return out, nativeError(ctx, p.preparationFailure)
		}
		return out, nativeError(ctx, err)
	}
	original, err := p.RestoreRequestKey(ctx, bound, wire)
	if err != nil {
		return out, nativeError(ctx, err)
	}
	if p.binding != original {
		// Existing mappings disclose only original status. Today's key version,
		// actor session or configuration cannot construct unexecuted old work.
		p.binding = original
		out, err = p.coordinator.RecoverFeatureCommand(ctx, recoveryQuery(original), s.decision(original.TenantID, actor.UserID, op.OperationID, "identity.user", string(r.UserID), r.CorrelationID))
		return out, nativeError(ctx, err)
	}
	plan, err := p.plan()
	if err != nil {
		return out, nativeError(ctx, err)
	}
	reservation, out, err := p.coordinator.ReserveCommand(ctx, p.binding, p.command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return out, nativeError(ctx, err)
	}
	w, err := p.coordinator.Begin(ctx, reservation)
	if err != nil {
		return out, identity.UnknownCommitError{CommandID: original.CommandID}
	}
	// Each terminal owner handles its own cleanup, including unknown outcomes.
	// The fallback is only for an exceptional exit before that owner returns.
	finalized := false
	defer func() {
		if finalized {
			return
		}
		out, err = p.coordinator.Abort(w, identity.UnavailableError{})
		err = nativeError(ctx, err)
	}()
	provisional, err := p.coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		out, err = p.coordinator.Abort(w, err)
		finalized = true
		return out, nativeError(ctx, err)
	}
	out, err = p.coordinator.Commit(w, provisional)
	finalized = true
	return out, nativeError(ctx, err)
}

func (s *Service) administrativeRevocationAdmission(ctx context.Context, r apikey.AdministrativeRevocation) (*administrativeRevocationPhase, error) {
	started, err := s.primaryTime(ctx)
	if err != nil {
		return nil, err
	}
	observed, err := s.human(ctx, r.Authentication)
	if err != nil {
		return nil, err
	}
	actor, err := observed.Session.Bindings()
	if err != nil || !started.Before(managementProofDeadline(actor)) {
		return nil, apikey.ErrDenied
	}
	// This separate target resource cannot be satisfied by self/configuration
	// permission alone. The sole coordinator additionally checks its native
	// exact identity.user target policy for admission and original recovery.
	for _, resource := range []struct{ kind, id string }{{"api-key-user", string(r.UserID)}, {"api-key", s.config().Configuration.Spec().ID}} {
		if err := s.allow(ctx, s.decision(r.Authentication.TenantID, actor.UserID, administrativeRevocationOperation().OperationID, resource.kind, resource.id, r.CorrelationID)); err != nil {
			return nil, err
		}
	}
	status, err := s.directory.GetStatus(ctx, identity.UserStatusQuery{TenantID: r.Authentication.TenantID, UserID: actor.UserID})
	if err != nil {
		return nil, nativeError(ctx, err)
	}
	if status.User.Status != identity.StatusActive {
		return nil, apikey.ErrDenied
	}
	authority, err := s.configurationAuthority(ctx, r.Authentication.TenantID)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(struct {
		UserID          identity.UserID
		KeyID           apikey.KeyID
		ExpectedVersion uint64
		Configuration   apikey.ConfigurationSpec
		Network         string
	}{r.UserID, r.KeyID, r.ExpectedVersion, s.config().Configuration.Spec(), r.Network})
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "apikey.administrator-revoke.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}})
	if err != nil {
		return nil, err
	}
	return &administrativeRevocationPhase{service: s, request: r, observed: observed, status: status, started: started, until: minTime(minTime(observed.ValidUntil(), started.Add(20*time.Second)), managementProofDeadline(actor)), authority: authority, intent: intent}, nil
}

func (*administrativeRevocationPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/apikey/postgres", ContractID: "identity.apikey", Version: 1}
}
func (*administrativeRevocationPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{administrativeRevocationOperation()}
}

func (p *administrativeRevocationPhase) mappingContext(b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	actor, err := p.observed.Session.Bindings()
	op := administrativeRevocationOperation()
	if err != nil || b.Namespace != p.service.config().RequestKeys.Namespace || b.Scope.TenantID != actor.TenantID || b.Scope.ActorID != identity.ActorID(actor.UserID) || b.Scope.ActorKind != authorization.SubjectUser || b.Scope.Method != "POST" || b.Scope.RouteID != op.OperationID || b.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}) || b.PolicyVersion != p.service.config().PolicyVersion || b.Admission.CommandID == "" || b.Admission.FingerprintKeyVersion == 0 || b.IntentDigest == ([32]byte{}) {
		return envelope.Context{}, apikey.ErrInvalid
	}
	wire, err := json.Marshal(struct {
		Namespace     string
		Scope         kernel.RequestKeyScope
		Admission     kernel.RequestKeyAdmission
		Feature       kernel.FeatureRegistration
		PolicyVersion uint64
		IntentDigest  [32]byte
	}{b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	return envelope.NewContext(map[string]string{"profile": "api-key-administrator-revoke-v1", "scope": hex.EncodeToString(digest[:])})
}

func (p *administrativeRevocationPhase) PrepareRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) (wire []byte, err error) {
	defer func() {
		if err != nil {
			p.preparationFailure = err
		}
	}()
	want, _ := p.intent.Fields()
	got, ok := intent.Fields()
	if !ok || !reflect.DeepEqual(want, got) {
		return nil, apikey.ErrInvalid
	}
	aad, err := p.mappingContext(b)
	if err != nil {
		return nil, err
	}
	record, profile, err := p.service.managementRecord(ctx, p.request.Authentication.TenantID, p.request.KeyID)
	if err != nil {
		return nil, err
	}
	// A retained key is revoked under the current authority it lives beneath,
	// with no verification lease: a compromised key must be revocable at any time.
	p.retained = p.service.isRetainedRevision(profile)
	if !p.retained && profile.Spec() != p.service.config().Configuration.Spec() || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != p.request.UserID {
		return nil, apikey.ErrDenied
	}
	if record.Version != p.request.ExpectedVersion {
		return nil, identity.ConflictError{}
	}
	if record.Status != apikey.KeyActive || record.AuthorityVersion == ^uint64(0) || record.RootVersion == ^uint64(0) || p.authority.Version == ^uint64(0) {
		return nil, apikey.ErrDenied
	}
	p.before = record
	p.after = record
	p.after.Version++
	p.after.AuthorityVersion++
	p.after.RootVersion++
	p.after.Status, p.after.Grant = apikey.KeyRevoked, []string{}
	p.beforeWire, err = encodeRecord(p.before, profile)
	if err != nil {
		return nil, err
	}
	p.afterWire, err = encodeRecord(p.after, profile)
	if err != nil {
		return nil, err
	}
	p.verified, err = p.service.primaryTime(ctx)
	if err != nil {
		return nil, err
	}
	if p.observed.ValidateAt(p.verified) != nil || p.verified.Before(p.started) || p.verified.Sub(p.started) > profile.Spec().MaximumRead || !p.verified.Before(p.until) {
		return nil, apikey.ErrDenied
	}
	actor, _ := p.observed.Session.Bindings()
	op := administrativeRevocationOperation()
	correlation := p.request.CorrelationID
	if correlation == "" {
		correlation = string(b.Admission.CommandID)
	}
	p.binding = identity.CommandBinding{CommandID: b.Admission.CommandID, TenantID: actor.TenantID, UserID: p.request.UserID, ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(record.ID), SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.service.config().PolicyID, PolicyVersion: p.service.config().PolicyVersion, CorrelationID: correlation}
	fields, err := sessionpg.OriginalSessionFields(p.observed.Session)
	if err != nil {
		return nil, err
	}
	type authorityWire apikey.ConfigurationAuthorityBinding
	snapshot, err := json.Marshal(struct {
		Request                        []identity.FeatureField
		Before                         []byte
		Authority                      authorityWire
		StatusVersion, StatusAuthority uint64
		Started, Verified, Until       time.Time
	}{want, p.beforeWire, authorityWire(p.authority), p.status.User.Version, p.status.AuthorityVersion, p.started, p.verified, p.until})
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	digest := sha256.Sum256(snapshot)
	p.fields = append([]identity.FeatureField{{Name: "apikey.administrator-revoke.snapshot", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}}, fields...)
	p.command, err = identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: p.fields}, p.request.Authentication.Bearer)
	if err != nil {
		return nil, err
	}
	wire, err = json.Marshal(storedBinding(p.binding))
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	return p.service.seal(ctx, aad, wire)
}

func (p *administrativeRevocationPhase) RestoreRequestKey(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	aad, err := p.mappingContext(b)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	plain, err := p.service.open(ctx, aad, wire, 4096)
	defer clear(plain)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	var saved storedBinding
	if decodeCanonical(plain, &saved) != nil {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	original := identity.CommandBinding(saved)
	if original.ValidateFor(administrativeRevocationOperation()) != nil || original.CommandID != b.Admission.CommandID || original.TenantID != b.Scope.TenantID || original.ActorID != b.Scope.ActorID || original.ActorKind != b.Scope.ActorKind || original.UserID != p.request.UserID || original.RecordID != string(p.request.KeyID) || original.PolicyID != p.service.config().PolicyID || original.PolicyVersion != b.PolicyVersion {
		return identity.CommandBinding{}, identity.UnavailableError{}
	}
	return original, nil
}
