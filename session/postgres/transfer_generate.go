package postgres

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// TransferGeneratorConfig selects one native password-browser source and one
// response-only HTTPS target. TargetPolicy identifies the target opener's
// current policy, independently of the source command's policy. Deployment is
// a stable scope for the existing preparation envelope. Dependencies are
// borrowed. Install the existing request, preparation, counter, capability,
// audit, lifecycle, session, and target pre-auth schemas before enabling it.
type TransferGeneratorConfig struct {
	Execution           IssueExecutorConfig
	Source              SessionServiceConfig
	SourceOrigin        string
	Target              session.SessionTransferTarget
	TargetPolicy        string
	TargetPolicyVersion uint64
	SourceCSRF          session.CSRFKey
	RequestKeys         kernel.RequestKeyConfig
	Counters            *riskpg.Repository
	Capabilities        *capabilitypg.Issuer
	Preparation         *capabilitypg.IssuancePreparationCodec
	Envelopes           *envelope.Service
	EnvelopeKey         string
	Deployment          string
}

// TransferGenerator issues a one-use proof for a pre-opened target flow. It
// does not transfer a session. A new invocation owns no additional database,
// transaction engine, or background task.
type TransferGenerator struct {
	pool   *database.Pool
	source *session.SessionService
	config TransferGeneratorConfig
}

// Format hides retained owner handles and deployment configuration.
func (TransferGenerator) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferGenerator(redacted)"))
}

// NewTransferGenerator validates trusted composition without writing or
// applying migrations. A zero value denies. Retain the primary and all
// configured owner keys while original commands can be recovered.
func NewTransferGenerator(pool *database.Pool, c TransferGeneratorConfig) (*TransferGenerator, error) {
	if c.Target.Delivery() != session.TransferResponseOnly || c.Target.Audience() != c.Source.Validation.Audience ||
		c.Target.Origin() == c.SourceOrigin || c.SourceCSRF.Version() == 0 || !scopeID(c.TargetPolicy) || c.TargetPolicyVersion == 0 ||
		!scopeID(c.Deployment) || !scopeID(c.EnvelopeKey) || c.Counters == nil || c.Capabilities == nil || c.Preparation == nil || c.Envelopes == nil ||
		c.Source.Repository.Schema != c.Execution.Repository.Schema || c.Source.Profile.AuthenticationMethod != "password" ||
		c.Source.Profile.CredentialKind != identity.CredentialPassword || c.Source.Profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(c.SourceOrigin, c.Target.Audience(), session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	x := c.Execution
	if nilIssueDependency(x.Authorization) || nilIssueDependency(x.Clock) || !scopeID(x.PolicyID) || x.PolicyVersion == 0 ||
		x.AuditRetentionVersion == 0 || x.Coordinator.MaximumDuration < time.Millisecond || x.Coordinator.MaximumDuration > 30*time.Second {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, c.Source)
	if err != nil {
		return nil, err
	}
	c.Execution.Coordinator = copyRevokeCoordinatorConfig(x.Coordinator)
	c.Source.Validation.LookupKeys = append([]session.DigestKey(nil), c.Source.Validation.LookupKeys...)
	owner := &TransferGenerator{pool: pool, source: source, config: c}
	if _, _, err := owner.coordinator(&transferGenerationPhase{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// Format hides credentials and trusted deployment configuration.
func (TransferGeneratorConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferGeneratorConfig(redacted)"))
}

// MarshalJSON protects trusted owner and key configuration.
func (TransferGeneratorConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// TransferGenerateRequest borrows an ordinary source Cookie credential and its
// synchronizer. Origin and Network come from trusted transport admission. The
// client supplies only the previously opened target flow ID and retry key;
// it cannot select a destination, audience, delivery mode, user, or lifetime.
type TransferGenerateRequest struct {
	Source       session.GetRequest
	CSRF         session.CSRFToken
	Origin       string
	Network      netip.Addr
	TargetFlowID identity.PreAuthTransactionID
	RequestKey   identity.IdempotencyKey
}

// Format hides the browser, synchronizer, and private request bindings.
func (TransferGenerateRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferGenerateRequest(redacted)"))
}

// MarshalJSON prevents serialization of borrowed credentials.
func (TransferGenerateRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// TransferGenerateResult provides a proof only for a newly acknowledged exact
// commit. Consume its reveal custody once; retries, denial, and recovery never
// return that proof or another one. This is not a session or admission result.
type TransferGenerateResult struct {
	Receipt   identity.CommandResult
	Proof     capability.Proof
	ExpiresAt time.Time
	Replayed  bool
}

// Format hides proof custody and internal receipt fields.
func (TransferGenerateResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.TransferGenerateResult(redacted)"))
}

// MarshalJSON prevents disclosure of proof and internal receipt fields.
func (TransferGenerateResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Generate verifies the source browser and CSRF, then stages one native proof
// for the unchanged target flow. The same key and stable intent recover only
// original metadata. An ambiguous acknowledgement is never a new proof.
func (g *TransferGenerator) Generate(ctx context.Context, req TransferGenerateRequest) (out TransferGenerateResult, err error) {
	var executing identity.CommandBinding
	defer func() {
		if recover() != nil {
			out, err = TransferGenerateResult{}, session.ErrUnavailable
			if executing.CommandID != "" {
				out.Receipt = identity.CommandResult{Binding: executing, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: kernel.SessionTransferGenerateRegistration().Operation}}
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
	}()
	if g == nil || g.source == nil || ctx == nil || req.Origin != g.config.SourceOrigin || req.Source.Credential.Kind() != session.CredentialCookie ||
		!req.Network.IsValid() || req.Network.Zone() != "" {
		return out, session.ErrInvalidInput
	}
	x := g.config.Execution
	ctx, cancel := context.WithTimeout(ctx, x.Coordinator.MaximumDuration)
	defer cancel()
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	source, err := g.source.PrepareTransferSource(observed, g.config.Target)
	if err != nil {
		return out, err
	}
	original, _ := source.Bindings()
	spec, err := original.Session.Bindings()
	if err != nil || spec.TenantID != req.Source.TenantID || original.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, req.CSRF, g.config.SourceCSRF) != nil {
		return out, identity.ForbiddenError{}
	}
	intent, err := transferGenerationIntent(original.Session, g.config.Target, req.TargetFlowID, req.Origin)
	if err != nil {
		return out, err
	}
	fields, _ := intent.Fields()
	fields = append(fields, transferTextField("transfer.source-policy", x.PolicyID), transferTextField("transfer.target-policy", g.config.TargetPolicy),
		identity.FeatureField{Name: "transfer.source-policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: x.PolicyVersion}},
		identity.FeatureField{Name: "transfer.target-policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: g.config.TargetPolicyVersion}})
	intent, err = identity.NewRequestIntent(fields)
	if err != nil {
		return out, err
	}
	p := &transferGenerationPhase{owner: g, observed: source, record: original.Session, csrf: req.CSRF}
	defer p.releaseProof()
	coord, registry, err := g.coordinator(p)
	if err != nil {
		return out, err
	}
	op := kernel.SessionTransferGenerateRegistration().Operation
	scope := kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	p.binding = identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: scope.ActorID, ActorKind: scope.ActorKind, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: spec.SessionID, PolicyID: x.PolicyID, PolicyVersion: x.PolicyVersion}
	keyCaller := p.caller()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := coord.ResolveRequestKey(ctx, scope, req.RequestKey, intent, keyCaller)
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
	if err = (&IssueExecutor{authorize: x.Authorization, clock: x.Clock, policyVersion: x.PolicyVersion}).allow(ctx, caller); err != nil {
		return out, err
	}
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
	p.flow, err = ReadPreAuth(ctx, g.pool.Raw(), g.config.Source.Repository, spec.TenantID, req.TargetFlowID)
	if err != nil {
		return out, err
	}
	flow, err := p.flow.Bindings()
	if err != nil || !g.validTargetFlow(flow.Binding, req.TargetFlowID) {
		return out, identity.ForbiddenError{}
	}
	p.issued = original.IssuedAt
	p.expires = original.ExpiresAt
	if deadline := flow.Binding.ExpiresAt.UTC().Truncate(time.Second); deadline.Before(p.expires) {
		p.expires = deadline
	}
	if !x.Clock.Now().Before(p.expires) {
		return out, identity.ForbiddenError{}
	}
	p.scope = capabilitypg.SessionTransferScope{TenantID: spec.TenantID, UserID: spec.UserID, SourceSessionID: spec.SessionID, SourceFamilyID: spec.FamilyID,
		SourceSessionVersion: spec.Version, SourceFamilyVersion: spec.FamilyVersion, TargetOrigin: g.config.Target.Origin(), TargetAudience: g.config.Target.Audience()}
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
		// Both callers share the exact mapped intent. A racer may have sampled
		// different original counter time before either command was reserved.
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
	if out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		return out, session.ErrUnavailable
	}
	out.Replayed = !p.applied || len(p.reveal) == 0
	if out.Replayed {
		return out, nil
	}
	now := x.Clock.Now()
	if ctx.Err() != nil || source.ValidateAt(now) != nil || !now.Before(p.expires) {
		return out, identity.ForbiddenError{}
	}
	out.Proof, err = capability.ParseProof(string(p.reveal), capability.DefaultLimits())
	if err == nil {
		out.ExpiresAt = p.expires
	}
	return out, err
}

func (g *TransferGenerator) validTargetFlow(b session.PreAuthBinding, id identity.PreAuthTransactionID) bool {
	i := b.Intent
	return b.ID == id && i.Purpose == session.PreAuthSessionTransfer && i.Action == session.SessionTransferConsumeAction &&
		i.Origin == g.config.Target.Origin() && i.PolicyID == g.config.TargetPolicy && i.PolicyVersion == g.config.TargetPolicyVersion
}

func transferGenerationIntent(source session.Session, target session.SessionTransferTarget, flow identity.PreAuthTransactionID, origin string) (identity.RequestIntent, error) {
	s, err := source.Bindings()
	_, flowErr := identity.ParsePreAuthTransactionID(string(flow))
	if err != nil || flowErr != nil || !strings.HasPrefix(origin, "https://") || origin == target.Origin() || target.Delivery() != session.TransferResponseOnly || s.Audience != target.Audience() {
		return identity.RequestIntent{}, session.ErrInvalidInput
	}
	op := kernel.SessionTransferGenerateRegistration().Operation
	return identity.NewRequestIntent([]identity.FeatureField{
		transferTextField("transfer.schema", op.SchemaID), transferTextField("transfer.source", s.SessionID), transferTextField("transfer.family", s.FamilyID),
		{Name: "transfer.source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Version}},
		{Name: "transfer.family-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.FamilyVersion}},
		transferTextField("transfer.source-origin", origin), transferTextField("transfer.target-origin", target.Origin()), transferTextField("transfer.audience", target.Audience()),
		transferTextField("transfer.delivery", "response"), transferTextField("transfer.target-flow", string(flow)),
	})
}

func transferTextField(name, value string) identity.FeatureField {
	return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
}

func (g *TransferGenerator) coordinator(p *transferGenerationPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	return g.coordinatorWithPolicy(p, g.config.Execution.PolicyVersion)
}

func (g *TransferGenerator) coordinatorWithPolicy(p *transferGenerationPhase, revision uint64) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	return g.transferCoordinator(p, g.config.Capabilities, revision)
}

func (g *TransferGenerator) transferCoordinator(p kernel.FeatureExecutionContributor, capabilityOwner kernel.Contributor, revision uint64) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	x := g.config.Execution
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: x.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	audit, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := identityoutbox.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audit, lifecycle, p, g.config.Counters, capabilityOwner})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: x.Authorization, Clock: x.Clock, PolicyVersion: revision}
	x.Coordinator.QueryPolicy, x.Coordinator.AdmissionPolicy = &policy, &policy
	keys := g.config.RequestKeys
	keys.Policy = policy
	c, err := kernel.NewCoordinatorWithRequestKeys(g.pool, r, x.Coordinator, keys)
	return c, r, err
}
