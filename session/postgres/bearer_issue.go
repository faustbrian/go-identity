package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// BearerIssuer consumes only the configured author's committed one-use capsule.
// It borrows that owner's pool, keys and protected participants. Alias creation,
// capability use and protected audit share the existing coordinator transaction.
// Install BearerAliasMigrationSource before activation. Zero denies.
type BearerIssuer struct {
	authorizer *BearerAuthorizer
	native     *Repository
}

// NewBearerIssuer selects the exact existing authorizer configuration without
// I/O. It enables neither HTTP nor bearer lookup in any existing reader.
func NewBearerIssuer(authorizer *BearerAuthorizer) (*BearerIssuer, error) {
	if authorizer == nil || authorizer.pool == nil || authorizer.source == nil {
		return nil, session.ErrInvalidInput
	}
	native, err := NewRepository(authorizer.pool, authorizer.config.Source.Repository)
	if err != nil {
		return nil, err
	}
	return &BearerIssuer{authorizer: authorizer, native: native}, nil
}

// BearerIssueRequest contains only the portable continuation/origin and trusted
// network fact. No cookie, CSRF, audience, session or lifetime override exists.
type BearerIssueRequest struct {
	Intent  session.BearerIssueRequest
	Network netip.Addr
}

// BearerIssueResult carries a credential only for a newly acknowledged commit.
// Replays and uncertain outcomes retain metadata only. Recovery is opaque native
// correlation, not an HTTP token or permission to resume credential delivery.
type BearerIssueResult struct {
	Receipt  identity.CommandResult
	Issuance session.BearerIssueResult
	Replayed bool
	Recovery BearerIssueRecovery
}

// BearerIssueRecovery retains the exact original native command, not a second
// journal. Use a current authenticated caller with Recover; never expose it.
type BearerIssueRecovery struct {
	binding    identity.CommandBinding
	deployment string
	origin     bearerIssueOrigin
}

// Recover reconciles existing effects under current query authorization. It
// never creates an alias or reconstructs a bearer, including after proof expiry.
func (s *BearerIssuer) Recover(ctx context.Context, recovery BearerIssueRecovery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if s == nil || s.authorizer == nil || ctx == nil || recovery.deployment != s.authorizer.config.Deployment || recovery.binding.ValidateFor(kernel.SessionBearerIssueRegistration().Operation) != nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	source, err := decodeRecord([]byte(recovery.origin.capsule.Source))
	if err != nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	p := &bearerIssuePhase{owner: s, binding: recovery.binding, origin: recovery.origin, source: source}
	c, _, err := s.coordinator(p)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return s.recoverPhase(ctx, p, c, caller)
}

// Issue authenticates the original signed capsule before deriving the sole
// keyed command. Preparation never persists plaintext token bytes. Only this
// invocation's acknowledged generation can reveal after known commit; unknown,
// failed, expired, restored or replayed commands return no credential.
func (s *BearerIssuer) Issue(ctx context.Context, req BearerIssueRequest) (out BearerIssueResult, err error) {
	var executing identity.CommandBinding
	var origin bearerIssueOrigin
	defer func() {
		if recover() != nil {
			out = BearerIssueResult{}
			err = session.ErrUnavailable
			if executing.CommandID != "" {
				out.Receipt = identity.CommandResult{Binding: executing, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: kernel.SessionBearerIssueRegistration().Operation}}
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
		if out.Receipt.Binding.CommandID != "" {
			out.Recovery = BearerIssueRecovery{binding: out.Receipt.Binding, deployment: s.authorizer.config.Deployment, origin: origin}
		}
	}()
	if s == nil || s.authorizer == nil || ctx == nil || req.Intent.Validate() != nil || req.Intent.Origin != s.authorizer.config.Target.Origin() || !req.Network.IsValid() || req.Network.Zone() != "" {
		return out, session.ErrInvalidInput
	}
	x := s.authorizer.config.Execution
	ctx, cancel := context.WithTimeout(ctx, x.Coordinator.MaximumDuration)
	defer cancel()
	wire, err := req.Intent.Continuation.Reveal()
	if err != nil {
		return out, err
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	origin, err = s.readOrigin(ctx, proof)
	if err != nil {
		return out, err
	}
	source, err := decodeRecord([]byte(origin.capsule.Source))
	if err != nil {
		return out, session.ErrUnavailable
	}
	spec, _ := source.Bindings()
	op := kernel.SessionBearerIssueRegistration().Operation
	p := &bearerIssuePhase{owner: s, origin: origin, source: source, binding: identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: spec.SessionID, PolicyID: x.PolicyID, PolicyVersion: x.PolicyVersion, CorrelationID: spec.SessionID}}
	c, registry, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	if err = p.permission(ctx); err != nil {
		return out, err
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{transferTextField("session-bearer.authorization", string(origin.capsule.Binding.CommandID)), transferTextField("session-bearer.capsule", origin.digest), {Name: "session-bearer.source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.Version}}})
	if err != nil {
		return out, err
	}
	key, err := identity.NewIdempotencyKey([]byte("bearer-issue-" + base64.RawURLEncoding.EncodeToString(origin.plan.ProofFingerprint[:])))
	if err != nil {
		return out, err
	}
	caller := p.caller()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := c.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: p.binding.ActorID, ActorKind: p.binding.ActorKind, Method: "POST", RouteID: op.OperationID}, key, intent, caller)
	if err != nil {
		return out, err
	}
	p.binding.CommandID, p.binding.CorrelationID = admission.CommandID, string(admission.CommandID)
	history, err := c.ObserveCommandAdmission(ctx, p.query(), p.caller())
	if history.Validate() == nil && !history.Absent {
		out.Receipt, err = s.recoverPhase(ctx, p, c, p.caller())
		out.Replayed = true
		return out, err
	}
	if err != nil {
		return out, err
	}
	if !history.Absent {
		return out, session.ErrUnavailable
	}
	scope, err := base64.RawURLEncoding.Strict().DecodeString(origin.digest)
	if err != nil || len(scope) != 32 {
		return out, session.ErrUnavailable
	}
	prepared, err := s.authorizer.config.Capabilities.PrepareSessionBearerIssueConsumption(ctx, s.authorizer.pool, p.binding, origin.capsule.Binding.CommandID, [32]byte(scope), proof)
	if err != nil || prepared != origin.plan {
		if err == nil {
			err = identity.ForbiddenError{}
		}
		return out, err
	}
	fields, _ := intent.Fields()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields})
	if err != nil {
		return out, err
	}
	p.command, p.counters, err = s.authorizer.config.Counters.PrepareCommandCounters(command, risk.Subject{Actor: string(spec.UserID), Resource: spec.SessionID, Network: req.Network.Unmap().String()}, x.Clock.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		return out, err
	}
	if err = p.declare(registry); err != nil {
		return out, err
	}
	executing = p.binding
	out.Receipt, err = c.ExecutePreparedFeature(ctx, p.command, p.plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			if h, _ := c.ObserveCommandAdmission(ctx, p.query(), p.caller()); h.Validate() == nil && !h.Absent {
				out.Receipt, err = s.recoverPhase(ctx, p, c, p.caller())
				out.Replayed = true
			}
		}
		return out, err
	}
	if out.Receipt.Binding != p.binding || out.Receipt.Feature == nil || out.Receipt.Feature.Operation != op {
		return out, session.ErrUnavailable
	}
	if out.Receipt.Outcome == identity.CommitOutcomeInProgress {
		out.Replayed = true
		return out, nil
	}
	if out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Receipt.Feature.BeforeVersion != spec.Version || out.Receipt.Feature.AfterVersion != spec.Version {
		return out, session.ErrUnavailable
	}
	out.Replayed = !p.applied || p.token == (session.Token{})
	if out.Replayed {
		return out, nil
	}
	if ctx.Err() != nil || p.checkTime(x.Clock.Now()) != nil {
		return out, identity.ForbiddenError{}
	}
	out.Issuance.Bearer, err = session.NewBearerIssueToken(p.token)
	if err == nil {
		out.Issuance.ExpiresAt = origin.capsule.BearerExpiresAt
		out.Issuance.NoStore = true
		out.Issuance.Transport = origin.capsule.Transport
	}
	return out, err
}

func (s *BearerIssuer) coordinator(p *bearerIssuePhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	g := s.authorizer
	x := g.config.Execution
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: x.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, p, g.config.Counters, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	x.Coordinator.QueryPolicy = &policy
	x.Coordinator.AdmissionPolicy = &policy
	keys := g.config.RequestKeys
	keys.Policy = policy
	c, err := kernel.NewCoordinatorWithRequestKeys(g.pool, r, x.Coordinator, keys)
	return c, r, err
}

func (BearerIssuer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerIssuer(redacted)"))
}
func (BearerIssueRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerIssueRequest(redacted)"))
}
func (BearerIssueResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerIssueResult(redacted)"))
}
func (BearerIssueRecovery) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerIssueRecovery(redacted)"))
}
func (BearerIssueRequest) MarshalJSON() ([]byte, error)  { return nil, session.ErrSecretSerialization }
func (BearerIssueResult) MarshalJSON() ([]byte, error)   { return nil, session.ErrSecretSerialization }
func (BearerIssueRecovery) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
