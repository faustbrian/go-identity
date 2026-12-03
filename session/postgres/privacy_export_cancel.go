package postgres

import (
	"context"
	"fmt"
	"slices"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// PrivacyExportCancellerConfig selects one ordinary password-cookie owner,
// primary archive, protected audit retention, and exact HTTPS origin. Apply
// the bounded cancellation migrations before constructing the feature.
type PrivacyExportCancellerConfig struct {
	Coordinator kernel.CoordinatorConfig
	Source      SessionServiceConfig
	// Authorization is a bounded in-process policy evaluator. It is called
	// during Apply and immediately before commit under primary authority
	// locks; do not make network or database calls in the evaluator.
	Authorization                        authorization.Service
	PolicyID                             string
	PolicyVersion, AuditRetentionVersion uint64
	Origin                               string
	CSRF                                 session.CSRFKey
	EvidenceKeys                         []identity.PrivacyExportEvidenceKey
}

// Format hides trusted configuration and credential custody.
func (PrivacyExportCancellerConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportCancellerConfig(redacted)"))
}

// MarshalJSON denies serialization of trusted keys.
func (PrivacyExportCancellerConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyExportCanceller performs acknowledged, audited download denial.
// It retains cleanup obligations but never calls archive storage.
type PrivacyExportCanceller struct {
	pool   *database.Pool
	source *session.SessionService
	config PrivacyExportCancellerConfig
}

// Format prevents diagnostics from traversing retained configuration.
func (*PrivacyExportCanceller) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportCanceller(redacted)"))
}

// NewPrivacyExportCanceller composes the existing primary and audit owners
// without opening connections or executing a migration. Borrowed dependencies
// remain caller-owned and must outlive requests.
func NewPrivacyExportCanceller(pool *database.Pool, config PrivacyExportCancellerConfig) (*PrivacyExportCanceller, error) {
	if nilIssueDependency(config.Authorization) || nilIssueDependency(config.Source.Validation.Clock) ||
		!scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.AuditRetentionVersion == 0 ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second ||
		config.Source.Profile.AuthenticationMethod != "password" || config.Source.Profile.CredentialKind != identity.CredentialPassword ||
		config.Source.Profile.CredentialOwner != "identity/password" || config.CSRF.Version() == 0 ||
		len(config.EvidenceKeys) == 0 || len(config.EvidenceKeys) > 32 {
		return nil, session.ErrInvalidInput
	}
	for i, key := range config.EvidenceKeys {
		if key == (identity.PrivacyExportEvidenceKey{}) || slices.Contains(config.EvidenceKeys[:i], key) {
			return nil, session.ErrInvalidInput
		}
	}
	if _, err := session.NewSessionTransferTarget(config.Origin, config.Source.Validation.Audience, session.TransferResponseOnly); err != nil {
		return nil, session.ErrInvalidInput
	}
	source, err := NewSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	config.EvidenceKeys = slices.Clone(config.EvidenceKeys)
	owner := &PrivacyExportCanceller{pool: pool, source: source, config: config}
	if _, _, err := owner.coordinator(&privacyExportCancelPhase{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// MatchesBrowser checks startup composition, not the caller's authority.
func (g *PrivacyExportCanceller) MatchesBrowser(origin string) bool {
	return g != nil && g.source != nil && g.config.Origin == origin
}

// PrivacyExportCancellationRequest borrows the original cookie and stored
// synchronizer. Intent never identifies a user or contains a retry key.
type PrivacyExportCancellationRequest struct {
	Source session.GetRequest
	CSRF   session.CSRFToken
	Origin string
	Intent identity.PrivacyExportCancelRequest
}

// Format redacts browser credentials and correlated request metadata.
func (PrivacyExportCancellationRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyExportCancellationRequest(redacted)"))
}

// MarshalJSON denies serialization of original credentials.
func (PrivacyExportCancellationRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Cancel observes current owner authority and commits download denial plus
// retained cleanup. Each authenticated retry observes original durable cleanup
// rather than allocating another operation. An ambiguous commit returns no
// provisional result.
func (g *PrivacyExportCanceller) Cancel(ctx context.Context, req PrivacyExportCancellationRequest) (identity.PrivacyExportCancelResult, error) {
	return g.cancel(ctx, req, nil)
}

// CancelAdmitted charges a trusted per-subject policy after checking the
// original session and CSRF, before reserving or mutating the command.
func (g *PrivacyExportCanceller) CancelAdmitted(ctx context.Context, req PrivacyExportCancellationRequest, admit func(context.Context, identity.TenantID, identity.UserID) error) (identity.PrivacyExportCancelResult, error) {
	if admit == nil {
		return identity.PrivacyExportCancelResult{}, session.ErrInvalidInput
	}
	return g.cancel(ctx, req, admit)
}

func (g *PrivacyExportCanceller) cancel(ctx context.Context, req PrivacyExportCancellationRequest, admit func(context.Context, identity.TenantID, identity.UserID) error) (out identity.PrivacyExportCancelResult, err error) {
	var executing identity.CommandID
	defer func() {
		if recover() != nil {
			out, err = identity.PrivacyExportCancelResult{}, session.ErrUnavailable
			if executing != "" {
				err = identity.UnknownCommitError{CommandID: executing}
			}
		}
	}()
	if g == nil || g.source == nil || ctx == nil || !g.MatchesBrowser(req.Origin) ||
		req.Source.Credential.Kind() != session.CredentialCookie || req.Intent.Validate() != nil {
		return out, session.ErrInvalidInput
	}
	cfg := g.config
	ctx, stop := context.WithTimeout(ctx, cfg.Coordinator.MaximumDuration)
	defer stop()
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return out, err
	}
	if !observed.Authenticated {
		return out, session.ErrUnauthenticated
	}
	now := cfg.Source.Validation.Clock.Now()
	if err := requireFreshPrivacyDownloadSession(observed, now); err != nil {
		return out, err
	}
	source, err := observed.Session.Bindings()
	if err != nil || source.TenantID != req.Source.TenantID || observed.Session.CSRFState().Check(
		session.CSRFBinding{TenantID: source.TenantID, SessionID: source.SessionID, SessionVersion: source.Version}, req.CSRF, cfg.CSRF) != nil {
		return out, identity.ForbiddenError{}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, session.ErrUnavailable
	}
	registration := kernel.PrivacyExportCancellationRegistration()
	op := registration.Operation
	b := identity.CommandBinding{
		CommandID: id, TenantID: source.TenantID, UserID: source.UserID, ActorID: identity.ActorID(source.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: string(req.Intent.JobID),
		PolicyID: cfg.PolicyID, PolicyVersion: cfg.PolicyVersion, CorrelationID: string(id),
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(cfg.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind},
		Action: authorization.Action(op.OperationID), Resource: authorization.Resource{Type: "privacy_export", ID: authorization.ResourceID(req.Intent.JobID)},
	}}
	if err := (&IssueExecutor{authorize: cfg.Authorization, clock: cfg.Source.Validation.Clock}).allow(ctx, caller); err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, b.TenantID, b.UserID); err != nil {
			return out, err
		}
	}
	if err := requireFreshPrivacyDownloadSession(observed, cfg.Source.Validation.Clock.Now()); err != nil {
		return out, err
	}
	version := req.Intent.ExpectedVersion
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{
		transferTextField("privacy-cancel.session", source.SessionID),
		{Name: "privacy-cancel.session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: source.Version}},
		{Name: "privacy-cancel.export-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}},
		transferTextField("privacy-cancel.origin", cfg.Origin),
	}})
	if err != nil {
		return out, err
	}
	p := &privacyExportCancelPhase{owner: g, command: command, binding: b, caller: caller, observed: observed, csrf: req.CSRF, version: version}
	coordinator, registry, err := g.coordinator(p)
	if err != nil {
		return out, err
	}
	audit, err := privacyDownloadAuditPlan(b, op, now, kernel.PrivacyExportCancellationAudit, version, cfg.AuditRetentionVersion)
	if err != nil {
		return out, err
	}
	plan := kernel.CommandPlan{
		Contributors: registry.Descriptors(), Feature: &registration, SubjectType: "privacy_export",
		PrivacyExportCancellationVersion: version, Audits: []kernel.AuditPlan{audit},
	}
	p.audit = audit
	plan, err = coordinator.PrepareCommandPlan(b, command, plan)
	if err != nil {
		return out, err
	}
	executing = b.CommandID
	reservation, receipt, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil {
		return out, err
	}
	if reservation == (kernel.Reservation{}) {
		if receipt.Outcome == identity.CommitOutcomeUnknown {
			return out, identity.UnknownCommitError{CommandID: b.CommandID}
		}
		return out, session.ErrUnavailable
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return out, err
	}
	defer coordinator.Abort(work, identity.UnavailableError{})
	provisional, applyErr := coordinator.ApplyFeature(ctx, work, command)
	if applyErr != nil {
		receipt, err = coordinator.Abort(work, applyErr)
		if receipt.Outcome == identity.CommitOutcomeUnknown {
			return out, identity.UnknownCommitError{CommandID: b.CommandID}
		}
		if err == nil {
			err = applyErr
		}
		return out, err
	}
	receipt, err = coordinator.Commit(work, provisional)
	if receipt.Outcome == identity.CommitOutcomeUnknown {
		return out, identity.UnknownCommitError{CommandID: b.CommandID}
	}
	if err != nil {
		return out, err
	}
	if receipt.Binding != b || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != op ||
		receipt.Feature.BeforeVersion != version || receipt.Feature.AfterVersion != version || p.result.Validate() != nil {
		return out, session.ErrUnavailable
	}
	if ctx.Err() != nil || requireFreshPrivacyDownloadSession(observed, cfg.Source.Validation.Clock.Now()) != nil {
		return out, identity.ForbiddenError{}
	}
	return p.result, nil
}

func (g *PrivacyExportCanceller) coordinator(p *privacyExportCancelPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	cfg := g.config
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: cfg.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, p})
	if err != nil {
		return nil, nil, err
	}
	policy := kernel.CommandQueryPolicy{Authorization: cfg.Authorization, Clock: cfg.Source.Validation.Clock, PolicyVersion: cfg.PolicyVersion}
	cfg.Coordinator.QueryPolicy, cfg.Coordinator.AdmissionPolicy = &policy, &policy
	coordinator, err := kernel.NewCoordinator(g.pool, registry, cfg.Coordinator)
	return coordinator, registry, err
}
