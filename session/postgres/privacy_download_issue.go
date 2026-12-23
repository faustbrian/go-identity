package postgres

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// PrivacyDownloadIssuerConfig selects an opt-in password-browser download
// issuance owner with one configured HTTPS origin and audience. The primary,
// session, audit, capability, archive and preparation schemas must already be
// installed. Dependencies are borrowed and must support concurrent bounded use.
type PrivacyDownloadIssuerConfig struct {
	Coordinator                          kernel.CoordinatorConfig
	Source                               SessionServiceConfig
	Authorization                        authorization.Service
	PolicyID                             string
	PolicyVersion, AuditRetentionVersion uint64
	Origin, Audience, Issuer             string
	TTL                                  time.Duration
	CSRF                                 session.CSRFKey
	EvidenceKeys                         []identity.PrivacyExportEvidenceKey
	Capabilities                         *capabilitypg.Issuer
	Preparation                          *capabilitypg.IssuancePreparationCodec
	Envelopes                            *envelope.Service
	EnvelopeKey, Deployment              string
}

// Format hides trusted configuration and credential custody.
func (PrivacyDownloadIssuerConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadIssuerConfig(redacted)"))
}

// MarshalJSON denies accidental export of trusted configuration.
func (PrivacyDownloadIssuerConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloadIssuer issues or rotates one proof for an existing ready
// archive. It does not publish an archive, consume a proof or serve content.
type PrivacyDownloadIssuer struct {
	pool   *database.Pool
	source *session.SessionService
	config PrivacyDownloadIssuerConfig
}

// MatchesBrowser reports whether the configured origin and audience match
// exactly. It is a startup composition check, not session or grant authority.
func (g *PrivacyDownloadIssuer) MatchesBrowser(origin, audience string) bool {
	return g != nil && g.source != nil && g.config.Origin == origin && g.config.Audience == audience
}

// NewPrivacyDownloadIssuer composes the original native owners without I/O.
// The selected cohort has password-authenticated, non-organization sessions.
// Other cohorts fail closed rather than dropping a required authority check.
func NewPrivacyDownloadIssuer(pool *database.Pool, config PrivacyDownloadIssuerConfig) (*PrivacyDownloadIssuer, error) {
	if pool == nil || pool.Raw() == nil || nilIssueDependency(config.Authorization) || nilIssueDependency(config.Source.Validation.Clock) ||
		!scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.AuditRetentionVersion == 0 ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second ||
		config.Source.Profile.AuthenticationMethod != "password" || config.Source.Profile.CredentialKind != identity.CredentialPassword || config.Source.Profile.CredentialOwner != "identity/password" ||
		config.CSRF.Version() == 0 || config.TTL < time.Second || config.TTL > 5*time.Minute ||
		len(config.EvidenceKeys) == 0 || len(config.EvidenceKeys) > 32 || config.Capabilities == nil || config.Preparation == nil || config.Envelopes == nil ||
		!scopeID(config.Deployment) || !scopeID(config.Audience) || config.EnvelopeKey == "" || len(config.Issuer) == 0 || len(config.Issuer) > 256 || strings.TrimSpace(config.Issuer) != config.Issuer {
		return nil, session.ErrInvalidInput
	}
	if _, err := session.NewSessionTransferTarget(config.Origin, config.Audience, session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	config.EvidenceKeys = slices.Clone(config.EvidenceKeys)
	issuer := &PrivacyDownloadIssuer{pool: pool, source: source, config: config}
	if _, _, err := issuer.coordinator(&privacyDownloadIssuePhase{owner: issuer}); err != nil {
		return nil, err
	}
	return issuer, nil
}

// PrivacyDownloadIssueRequest borrows an ordinary Cookie credential and its
// synchronizer. Origin is the actual admitted request origin. The client
// selects an exact version of its export, not a subject, audience or lifetime.
type PrivacyDownloadIssueRequest struct {
	Source                session.GetRequest
	CSRF                  session.CSRFToken
	Origin                string
	ExportID              identity.PrivacyExportJobID
	PublicationGeneration uint64
}

// Format redacts browser credentials and correlated request metadata.
func (PrivacyDownloadIssueRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadIssueRequest(redacted)"))
}

// MarshalJSON prevents serialization of borrowed credentials.
func (PrivacyDownloadIssueRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyDownloadIssueResult returns a proof only to the original caller of
// a newly acknowledged exact commit. No archive bytes or locator are returned.
type PrivacyDownloadIssueResult struct {
	Receipt   identity.CommandResult
	Proof     capability.Proof
	ExpiresAt time.Time
}

// Format redacts the proof and protected receipt.
func (PrivacyDownloadIssueResult) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyDownloadIssueResult(redacted)"))
}

// MarshalJSON denies implicit serialization of secret-bearing results.
func (PrivacyDownloadIssueResult) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Issue verifies the original fresh password session and CSRF, then rotates
// an unused download grant under the existing native coordinator. Each call
// is a new issue attempt; an ambiguous outcome never returns a proof or retries
// signing. This method has no caller-supplied retry key.
func (g *PrivacyDownloadIssuer) Issue(ctx context.Context, req PrivacyDownloadIssueRequest) (PrivacyDownloadIssueResult, error) {
	return g.issue(ctx, req, nil)
}

// IssueAdmitted requires a trusted subject admission after authenticating the
// original cookie and CSRF, before grant generation and rotation. A refusal
// leaves the current grant untouched. Nil admission is invalid.
func (g *PrivacyDownloadIssuer) IssueAdmitted(ctx context.Context, req PrivacyDownloadIssueRequest, admit PrivacyDownloadAdmit) (PrivacyDownloadIssueResult, error) {
	if admit == nil {
		return PrivacyDownloadIssueResult{}, session.ErrInvalidInput
	}
	return g.issue(ctx, req, admit)
}

func (g *PrivacyDownloadIssuer) issue(ctx context.Context, req PrivacyDownloadIssueRequest, admit PrivacyDownloadAdmit) (out PrivacyDownloadIssueResult, err error) {
	var executing identity.CommandBinding
	defer func() {
		if recover() != nil {
			out, err = PrivacyDownloadIssueResult{}, session.ErrUnavailable
			if executing.CommandID != "" {
				out.Receipt = identity.CommandResult{Binding: executing, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: kernel.PrivacyExportDownloadIssuanceOperation()}}
				err = identity.UnknownCommitError{CommandID: executing.CommandID}
			}
		}
	}()
	_, exportErr := identity.ParsePrivacyExportJobID(string(req.ExportID))
	if g == nil || g.source == nil || ctx == nil || req.Origin != g.config.Origin || req.Source.Credential.Kind() != session.CredentialCookie || exportErr != nil || req.PublicationGeneration == 0 {
		return out, session.ErrInvalidInput
	}
	cfg := g.config
	ctx, cancel := context.WithTimeout(ctx, cfg.Coordinator.MaximumDuration)
	defer cancel()
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	now := cfg.Source.Validation.Clock.Now()
	if err := requireFreshPrivacyDownloadSession(observed, now); err != nil {
		return out, err
	}
	source, err := observed.Session.Bindings()
	if err != nil || source.TenantID != req.Source.TenantID || observed.Session.CSRFState().Check(session.CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}, req.CSRF, cfg.CSRF) != nil {
		return out, identity.ForbiddenError{}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	op := kernel.PrivacyExportDownloadIssuanceOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: source.TenantID, UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(req.ExportID), PolicyID: cfg.PolicyID, PolicyVersion: cfg.PolicyVersion, CorrelationID: string(id)}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(cfg.PolicyVersion), CorrelationID: binding.CorrelationID, Request: authorization.Request{
		Tenant: authorization.TenantID(binding.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(binding.ActorID), Kind: binding.ActorKind}, Action: authorization.Action(op.OperationID), Resource: authorization.Resource{Type: "privacy_export", ID: authorization.ResourceID(req.ExportID)},
	}}
	if err := (&IssueExecutor{authorize: cfg.Authorization, clock: cfg.Source.Validation.Clock}).allow(ctx, caller); err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, PrivacyDownloadAdmission{TenantID: binding.TenantID, UserID: binding.UserID}); err != nil {
			return out, err
		}
		if err := ctx.Err(); err != nil {
			return out, readError(ctx, err)
		}
	}
	grantID, err := identity.NewSubjectID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{
		transferTextField("privacy-download.session", source.SessionID),
		{Name: "privacy-download.session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.Version}},
		{Name: "privacy-download.publication-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: req.PublicationGeneration}},
		transferTextField("privacy-download.origin", cfg.Origin), transferTextField("privacy-download.audience", cfg.Audience),
	}})
	if err != nil {
		return out, err
	}
	p := &privacyDownloadIssuePhase{owner: g, command: command, binding: binding, observed: observed, csrf: req.CSRF,
		spec: identity.PrivacyExportDownloadProofSpec{PublicationGeneration: req.PublicationGeneration, SessionID: source.SessionID, SessionVersion: source.Version, Origin: cfg.Origin, Issuer: cfg.Issuer, Audience: cfg.Audience, ID: string(grantID)}}
	defer func() { clear(p.reveal) }()
	coordinator, registry, err := g.coordinator(p)
	if err != nil {
		return out, err
	}
	if err := p.declare(registry, now); err != nil {
		return out, err
	}
	executing = binding
	out.Receipt, err = coordinator.ExecutePreparedFeature(ctx, command, p.plan)
	if err != nil {
		return out, err
	}
	if out.Receipt.Binding != binding || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Receipt.Feature == nil ||
		out.Receipt.Feature.Operation != op || out.Receipt.Feature.BeforeVersion != req.PublicationGeneration || out.Receipt.Feature.AfterVersion != req.PublicationGeneration ||
		!p.applied || len(p.reveal) == 0 {
		return out, session.ErrUnavailable
	}
	now = cfg.Source.Validation.Clock.Now()
	if ctx.Err() != nil || requireFreshPrivacyDownloadSession(observed, now) != nil || !now.Before(p.spec.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	out.Proof, err = capability.ParseProof(string(p.reveal), capability.DefaultLimits())
	if err == nil {
		out.ExpiresAt = p.spec.ExpiresAt
	}
	return out, err
}

func requireFreshPrivacyDownloadSession(observed session.GetResult, now time.Time) error {
	// now may be database time; the acceptance window belongs to the clock of
	// the service that accepted observed, and the session is judged across.
	lifetime, err := observed.Session.LifetimeAcross(now)
	if err != nil || !lifetime.Fresh || observed.Validate() != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (g *PrivacyDownloadIssuer) coordinator(p *privacyDownloadIssuePhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	cfg := g.config
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: cfg.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, p, cfg.Capabilities})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: cfg.Authorization, Clock: cfg.Source.Validation.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &policy, &policy
	coordinator, err := kernel.NewCoordinator(g.pool, registry, cfg.Coordinator)
	return coordinator, registry, err
}
