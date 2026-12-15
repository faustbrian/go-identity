package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// BearerAuthorizerConfig selects one native password-cookie source and one
// trusted exact bearer target. Install the existing keyed-command, preparation,
// protected-counter, audit and capability schemas before use. Dependencies are
// borrowed, bounded and concurrency-safe; this owner applies no migrations.
type BearerAuthorizerConfig struct {
	Execution                       IssueExecutorConfig
	Source                          SessionServiceConfig
	SourceOrigin                    string
	Target                          session.BearerIssuanceTarget
	SourceCSRF                      session.CSRFKey
	RequestKeys                     kernel.RequestKeyConfig
	Counters                        *riskpg.Repository
	Capabilities                    *capabilitypg.Issuer
	Preparation                     *capabilitypg.IssuancePreparationCodec
	Envelopes                       *envelope.Service
	EnvelopeKey, Deployment, Issuer string
}

// BearerAuthorizer authorizes a dedicated one-use continuation; it never creates
// or returns a session bearer. The sole existing coordinator owns every durable
// effect, keyed original command and recovery observation. Zero denies.
type BearerAuthorizer struct {
	pool   *database.Pool
	source *session.SessionService
	config BearerAuthorizerConfig
}

// NewBearerAuthorizer validates the opt-in original password-browser profile
// without I/O. It enables neither an issue executor nor an HTTP route. Keep all
// original owner keys available while their retained commands remain recoverable.
func NewBearerAuthorizer(pool *database.Pool, config BearerAuthorizerConfig) (*BearerAuthorizer, error) {
	x := config.Execution
	if pool == nil || pool.Raw() == nil || nilIssueDependency(x.Authorization) || nilIssueDependency(x.Clock) ||
		!scopeID(x.PolicyID) || x.PolicyVersion == 0 || x.AuditRetentionVersion == 0 ||
		x.Coordinator.MaximumDuration < time.Millisecond || x.Coordinator.MaximumDuration > 30*time.Second ||
		config.Source.Repository.Schema != x.Repository.Schema || config.Source.Profile.AuthenticationMethod != "password" ||
		config.Source.Profile.CredentialKind != identity.CredentialPassword || config.Source.Profile.CredentialOwner != "identity/password" ||
		config.Target.Audience() != config.Source.Validation.Audience || config.SourceCSRF.Version() == 0 ||
		config.Counters == nil || config.Capabilities == nil || config.Preparation == nil || config.Envelopes == nil ||
		!scopeID(config.EnvelopeKey) || !scopeID(config.Deployment) || len(config.Issuer) == 0 || len(config.Issuer) > 256 {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewBearerIssuanceTarget(config.SourceOrigin, config.Target.Audience(), config.Target.Transport()); err != nil {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewBearerIssuanceTarget(config.Target.Origin(), config.Target.Audience(), config.Target.Transport()); err != nil {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	config.Execution.Coordinator = copyRevokeCoordinatorConfig(x.Coordinator)
	config.Source.Validation.LookupKeys = append([]session.DigestKey(nil), config.Source.Validation.LookupKeys...)
	owner := &BearerAuthorizer{pool: pool, source: source, config: config}
	if _, _, err := owner.coordinator(&bearerAuthorizePhase{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// BearerAuthorizeRequest borrows an original password-cookie credential and its
// native synchronizer. Origin/Network are trusted transport facts; Intent must
// match the separately configured target. Lifetime uses exact PostgreSQL
// microsecond precision; finer durations deny rather than round intent.
// It contains no command selector.
type BearerAuthorizeRequest struct {
	Source  session.GetRequest
	CSRF    session.CSRFToken
	Origin  string
	Network netip.Addr
	Intent  session.BearerAuthorizeRequest
}

// BearerAuthorizeResult releases only the original newly committed continuation.
// Replayed and uncertain results contain historical metadata but no credential.
// Authorization never contains a session bearer. Automatic encoding is denied.
type BearerAuthorizeResult struct {
	Receipt       identity.CommandResult
	Authorization session.BearerAuthorizeResult
	Replayed      bool
}

// Authorize checks actual cookie/CSRF possession and session:bearer-issue
// permission before resolving the original keyed command. Generation follows
// acknowledged native admission; Apply and the final fence recheck every
// original primary authority. Retried commands reveal no continuation again.
// The original primary-read deadline and password freshness ceiling never
// renew. PostgreSQL samples the continuation timeline once; its 60-second
// maximum does not extend source admission, and restoration cannot reset it.
func (g *BearerAuthorizer) Authorize(ctx context.Context, req BearerAuthorizeRequest) (out BearerAuthorizeResult, err error) {
	var executing identity.CommandBinding
	defer func() {
		if recover() != nil {
			out, err = BearerAuthorizeResult{}, session.ErrUnavailable
			if executing.CommandID != "" {
				out.Receipt = identity.CommandResult{Binding: executing, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: kernel.SessionBearerAuthorizeRegistration().Operation}}
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
	}()
	if g == nil || g.source == nil || ctx == nil || req.Source.Credential.Kind() != session.CredentialCookie ||
		req.Origin != g.config.SourceOrigin || !req.Network.IsValid() || req.Network.Zone() != "" || req.Intent.Lifetime%time.Microsecond != 0 || req.Intent.Validate(g.config.Target) != nil {
		return out, session.ErrInvalidInput
	}
	x := g.config.Execution
	ctx, cancel := context.WithTimeout(ctx, x.Coordinator.MaximumDuration)
	defer cancel()
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	source, err := g.source.PrepareBearerIssuanceSource(observed, g.config.Target, req.Intent)
	if err != nil {
		return out, err
	}
	bound, err := source.Bindings()
	if err != nil {
		return out, err
	}
	spec, err := bound.Session.Bindings()
	if err != nil || spec.TenantID != req.Source.TenantID || bound.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, req.CSRF, g.config.SourceCSRF) != nil {
		return out, identity.ForbiddenError{}
	}
	intent, err := bearerAuthorizeIntent(bound, x.PolicyID, x.PolicyVersion, req.Origin)
	if err != nil {
		return out, err
	}
	op := kernel.SessionBearerAuthorizeRegistration().Operation
	p := &bearerAuthorizePhase{owner: g, observed: source, record: bound.Session, csrf: req.CSRF}
	defer func() { clear(p.reveal) }()
	p.binding = identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: spec.SessionID, PolicyID: x.PolicyID, PolicyVersion: x.PolicyVersion, CorrelationID: spec.SessionID}
	permission := p.caller()
	permission.Request.Action = "session:bearer-issue"
	permission.Request.Resource = authorization.Resource{Type: "session", ID: authorization.ResourceID(spec.SessionID), Attributes: authorization.Attributes{
		"bearer.audience": authorization.StringValue(g.config.Target.Audience()), "bearer.origin": authorization.StringValue(g.config.Target.Origin()),
		"bearer.transport": authorization.StringValue(string(g.config.Target.Transport())), "bearer.lifetime_us": authorization.IntValue(int64(bound.Lifetime / time.Microsecond)),
		"session.version": authorization.StringValue(strconv.FormatUint(spec.Version, 10)), "session.family": authorization.StringValue(spec.FamilyID),
		"session.family_version": authorization.StringValue(strconv.FormatUint(spec.FamilyVersion, 10)),
	}}
	if err := (&IssueExecutor{authorize: x.Authorization, clock: x.Clock}).allow(ctx, permission); err != nil {
		return out, err
	}
	coord, registry, err := g.coordinator(p)
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: p.binding.ActorID, ActorKind: p.binding.ActorKind, Method: "POST", RouteID: op.OperationID}
	keyCaller := p.caller()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := coord.ResolveRequestKey(ctx, scope, bound.RequestKey, intent, keyCaller)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) && unknown.CommandID != "" {
			b := p.binding
			b.CommandID, b.CorrelationID = unknown.CommandID, string(unknown.CommandID)
			out.Receipt = identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: op}}
		}
		return out, err
	}
	p.binding.CommandID, p.binding.CorrelationID = admission.CommandID, string(admission.CommandID)
	caller, query := p.caller(), p.query()
	history, err := coord.ObserveCommandAdmission(ctx, query, caller)
	if history.Validate() == nil && !history.Absent {
		out.Receipt, err = coord.RecoverFeatureCommand(ctx, query, caller)
		out.Replayed = true
		return out, err
	}
	if err != nil {
		return out, err
	}
	if !history.Absent {
		return out, session.ErrUnavailable
	}
	fields, ok := intent.Fields()
	if !ok {
		return out, session.ErrInvalidInput
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields})
	if err != nil {
		return out, err
	}
	p.command, p.counters, err = g.config.Counters.PrepareCommandCounters(command, risk.Subject{Actor: string(spec.UserID), Resource: spec.SessionID, Network: req.Network.Unmap().String()}, x.Clock.Now().UTC().Truncate(time.Microsecond))
	if err != nil {
		return out, err
	}
	if err := p.declare(registry); err != nil {
		return out, err
	}
	executing = p.binding
	out.Receipt, err = coord.ExecutePreparedFeature(ctx, p.command, p.plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			if h, _ := coord.ObserveCommandAdmission(ctx, query, caller); h.Validate() == nil && !h.Absent {
				out.Receipt, err = coord.RecoverFeatureCommand(ctx, query, caller)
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
	out.Replayed = !p.applied || len(p.reveal) == 0
	if out.Replayed {
		return out, nil
	}
	now := x.Clock.Now()
	if err := ctx.Err(); err != nil {
		return out, readError(ctx, err)
	}
	if source.ValidateAt(now) != nil || !now.Before(p.capsule.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	out.Authorization.Continuation, err = session.ParseBearerContinuation(string(p.reveal))
	if err == nil {
		out.Authorization.ExpiresAt = p.capsule.ExpiresAt
	}
	return out, err
}

func (g *BearerAuthorizer) coordinator(p *bearerAuthorizePhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	x := g.config.Execution
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: x.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, p, g.config.Counters, g.config.Capabilities})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: x.PolicyVersion}
	x.Coordinator.QueryPolicy, x.Coordinator.AdmissionPolicy = &policy, &policy
	keys := g.config.RequestKeys
	keys.Policy = policy
	c, err := kernel.NewCoordinatorWithRequestKeys(g.pool, r, x.Coordinator, keys)
	return c, r, err
}

// Format hides trusted owner dependencies and request or result custody.
func (BearerAuthorizerConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerAuthorizerConfig(redacted)"))
}

// Format hides the native owner's borrowed handles.
func (BearerAuthorizer) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerAuthorizer(redacted)"))
}

// Format hides browser and retry custody.
func (BearerAuthorizeRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerAuthorizeRequest(redacted)"))
}

// Format hides the continuation and protected receipt.
func (BearerAuthorizeResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.BearerAuthorizeResult(redacted)"))
}

// MarshalJSON denies implicit encoding of trusted configuration and custody.
func (BearerAuthorizerConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalJSON denies implicit encoding of browser and retry custody.
func (BearerAuthorizeRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalJSON denies implicit disclosure of the committed continuation.
func (BearerAuthorizeResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
