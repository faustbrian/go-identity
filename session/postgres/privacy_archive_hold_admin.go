package postgres

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// PrivacyArchiveHoldFence is a trusted storage-owner transition. The caller
// must durably accept only the exact predecessor or successor retry. It is
// called outside primary transactions. A failure never authorizes erasure.
type PrivacyArchiveHoldFence func(ctx context.Context, tenant identity.TenantID, subject identity.UserID, predecessor uint64, held bool) error

// PrivacyArchiveHoldAdministratorConfig selects existing primary owners and
// a trusted archive fence. The policy evaluator must be bounded and local:
// it is also called under the original primary authorization locks.
type PrivacyArchiveHoldAdministratorConfig struct {
	Coordinator                          kernel.CoordinatorConfig
	RequestKeys                          kernel.RequestKeyConfig
	Source                               SessionServiceConfig
	CSRF                                 session.CSRFKey
	PolicyID                             string
	PolicyVersion, AuditRetentionVersion uint64
	EvidenceKeys                         []identity.PrivacyExportEvidenceKey
	Reasons                              []string
	Fence                                PrivacyArchiveHoldFence
}

func (PrivacyArchiveHoldAdministratorConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyArchiveHoldAdministratorConfig(redacted)"))
}

func (PrivacyArchiveHoldAdministratorConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// PrivacyArchiveHoldAdministrator borrows a primary pool, ordinary MFA session
// reader and private archive fence. It owns no routes, schedulers or erasure.
type PrivacyArchiveHoldAdministrator struct {
	pool   *database.Pool
	source *session.SessionService
	config PrivacyArchiveHoldAdministratorConfig
}

func (*PrivacyArchiveHoldAdministrator) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyArchiveHoldAdministrator(redacted)"))
}

// NewPrivacyArchiveHoldAdministrator composes the password/TOTP administrator
// path after its native migrations. Database and storage lifetimes are borrowed.
func NewPrivacyArchiveHoldAdministrator(pool *database.Pool, config PrivacyArchiveHoldAdministratorConfig) (*PrivacyArchiveHoldAdministrator, error) {
	if config.Fence == nil || !scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.AuditRetentionVersion == 0 ||
		config.RequestKeys.Policy.PolicyVersion != config.PolicyVersion || nilIssueDependency(config.RequestKeys.Policy.Authorization) ||
		config.CSRF.Version() == 0 || config.Coordinator.MaximumDuration < time.Millisecond ||
		config.Coordinator.MaximumDuration > 30*time.Second ||
		len(config.Reasons) == 0 || len(config.Reasons) > 32 || len(config.EvidenceKeys) == 0 || len(config.EvidenceKeys) > 32 {
		return nil, session.ErrInvalidInput
	}
	for i, reason := range config.Reasons {
		if !archiveHoldReason(reason) || slices.Contains(config.Reasons[:i], reason) {
			return nil, session.ErrInvalidInput
		}
	}
	for i, key := range config.EvidenceKeys {
		if key == (identity.PrivacyExportEvidenceKey{}) || slices.Contains(config.EvidenceKeys[:i], key) {
			return nil, session.ErrInvalidInput
		}
	}
	source, err := NewMFAPasswordSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	config.EvidenceKeys, config.Reasons = slices.Clone(config.EvidenceKeys), slices.Clone(config.Reasons)
	owner := &PrivacyArchiveHoldAdministrator{pool: pool, source: source, config: config}
	if _, _, err := owner.coordinator(&privacyArchiveHoldPhase{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// PrivacyArchiveHoldRequest selects the exact subject and expected hold version.
// The human actor is derived only from the current password/TOTP cookie session.
// An idempotency key binds the original session, operation, subject and reason.
type PrivacyArchiveHoldRequest struct {
	Source          session.GetRequest
	CSRF            session.CSRFToken
	Key             identity.IdempotencyKey
	Subject         identity.UserID
	ExpectedVersion uint64
	Reason          string
}

func (PrivacyArchiveHoldRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.PrivacyArchiveHoldRequest(redacted)"))
}

func (PrivacyArchiveHoldRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Change places or releases an exact native hold. Placement fences storage
// before primary Work begins. Release advances storage only after a confirmed,
// current primary release. Retrying the same key never invents a second receipt.
func (g *PrivacyArchiveHoldAdministrator) Change(ctx context.Context, req PrivacyArchiveHoldRequest, held bool) (identity.CommandResult, error) {
	return g.change(ctx, req, held, nil)
}

// ChangeWithAdmission invokes a trusted transport's synchronous admission
// callback for the authenticated actor after fresh password/TOTP, CSRF and
// target policy validation. Admission runs before command preparation, even
// on an exact retry. It must finish in the original bounded authorization
// window and cannot grant write authority. A nil callback is invalid.
func (g *PrivacyArchiveHoldAdministrator) ChangeWithAdmission(ctx context.Context, req PrivacyArchiveHoldRequest, held bool, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if admit == nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	return g.change(ctx, req, held, admit)
}

func (g *PrivacyArchiveHoldAdministrator) change(ctx context.Context, req PrivacyArchiveHoldRequest, held bool, admit func(context.Context, identity.UserID) error) (out identity.CommandResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = identity.CommandResult{}, session.ErrUnavailable
		}
	}()
	if g == nil || g.source == nil || ctx == nil || req.Source.Credential.Kind() != session.CredentialCookie ||
		req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) || !slices.Contains(g.config.Reasons, req.Reason) {
		return out, session.ErrInvalidInput
	}
	if _, err := identity.ParseSubjectID(string(req.Subject)); err != nil {
		return out, session.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, g.config.Coordinator.MaximumDuration)
	defer cancel()
	p, err := g.admit(bounded, req, held)
	if err != nil {
		return out, err
	}
	original, stop, err := p.originalWindow(bounded)
	if err != nil {
		return out, err
	}
	defer stop()
	if admit != nil {
		if err := admit(original, p.actor.UserID); err != nil {
			return out, err
		}
		if err := p.eligible(original); err != nil {
			return out, err
		}
	}
	coordinator, registry, err := g.coordinator(p)
	if err != nil {
		return out, err
	}
	if err := p.prepare(original, req, coordinator, registry); err != nil {
		return out, err
	}
	return p.execute(original, coordinator, held)
}

func archiveHoldReason(s string) bool {
	if len(s) == 0 || len(s) > 128 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (g *PrivacyArchiveHoldAdministrator) admit(ctx context.Context, req PrivacyArchiveHoldRequest, held bool) (*privacyArchiveHoldPhase, error) {
	observed, err := g.source.Get(ctx, req.Source)
	if err != nil {
		return nil, err
	}
	if err := requireFreshArchiveHoldActor(observed, g.config.Source.Validation.Clock.Now()); err != nil {
		return nil, err
	}
	actor, err := observed.Session.Bindings()
	if err != nil || actor.TenantID != req.Source.TenantID || observed.Session.CSRFState().Check(
		session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version}, req.CSRF, g.config.CSRF) != nil {
		return nil, identity.ForbiddenError{}
	}
	reg, event, auditAction := kernel.PrivacyArchiveHoldPlaceRegistration(), "privacy.archive_hold_placed.v1", "identity.privacy_export.place_hold"
	if !held {
		reg, event, auditAction = kernel.PrivacyArchiveHoldReleaseRegistration(), "privacy.archive_hold_released.v1", "identity.privacy_export.release_hold"
	}
	p := &privacyArchiveHoldPhase{
		owner: g, observed: observed, actor: actor, csrf: req.CSRF, registration: reg, auditAction: auditAction,
		lifecycle: kernel.LifecyclePlan{EventType: event, BeforeVersion: req.ExpectedVersion, AfterVersion: req.ExpectedVersion + 1},
	}
	p.caller = authorization.DecisionContext{PolicyRevision: authorization.Revision(g.config.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(actor.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor.UserID)},
		Action: authorization.Action(reg.Operation.OperationID), Resource: authorization.Resource{Type: archiveHoldSubject, ID: authorization.ResourceID(req.Subject)},
	}}
	if err := g.allow(ctx, p.caller); err != nil {
		return nil, err
	}
	return p, nil
}

func (g *PrivacyArchiveHoldAdministrator) allow(ctx context.Context, caller authorization.DecisionContext) error {
	return (&IssueExecutor{authorize: g.config.RequestKeys.Policy.Authorization, clock: g.config.Source.Validation.Clock}).allow(ctx, caller)
}

func (g *PrivacyArchiveHoldAdministrator) coordinator(p *privacyArchiveHoldPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	cfg := g.config
	domain, err := kernel.NewRepository(g.pool, kernel.Config{MaximumDuration: cfg.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, p})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(g.pool, registry, cfg.Coordinator, cfg.RequestKeys)
	return coordinator, registry, err
}

func (p *privacyArchiveHoldPhase) prepare(ctx context.Context, req PrivacyArchiveHoldRequest, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry) error {
	op, cfg := p.registration.Operation, p.owner.config
	fields := []identity.FeatureField{
		transferTextField("archive-hold.actor-session", p.actor.SessionID),
		{Name: "archive-hold.actor-session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.actor.Version}},
		{Name: "archive-hold.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: req.ExpectedVersion}},
		transferTextField("archive-hold.reason", req.Reason),
	}
	intent, err := identity.NewRequestIntent(append(slices.Clone(fields), transferTextField("archive-hold.subject", string(req.Subject)),
		transferTextField("archive-hold.schema", op.SchemaID), transferTextField("archive-hold.policy", cfg.PolicyID),
		identity.FeatureField{Name: "archive-hold.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: cfg.PolicyVersion}}))
	if err != nil {
		return err
	}
	keyCaller := p.caller.Clone()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	key, err := coordinator.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: p.actor.TenantID, ActorID: identity.ActorID(p.actor.UserID),
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, req.Key, intent, keyCaller)
	if err != nil {
		return err
	}
	p.binding = identity.CommandBinding{CommandID: key.CommandID, TenantID: p.actor.TenantID, UserID: req.Subject, RecordID: string(req.Subject),
		ActorID: identity.ActorID(p.actor.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID,
		SchemaVersion: op.SchemaVersion, PolicyID: cfg.PolicyID, PolicyVersion: cfg.PolicyVersion, CorrelationID: string(key.CommandID)}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: op, Fields: fields})
	if err != nil {
		return err
	}
	p.caller.CorrelationID = p.binding.CorrelationID
	p.audit, err = p.auditPlan(cfg.Source.Validation.Clock.Now())
	if err != nil {
		return err
	}
	p.plan, err = coordinator.PrepareCommandPlan(p.binding, p.command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), Feature: &p.registration, SubjectType: archiveHoldSubject, Lifecycle: &p.lifecycle, Audits: []kernel.AuditPlan{p.audit},
	})
	return err
}

const archiveHoldSubject = "privacy_archive_hold"

func (p *privacyArchiveHoldPhase) auditPlan(now time.Time) (kernel.AuditPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now.UTC().Truncate(time.Microsecond), Action: p.auditAction, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: archiveHoldSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": archiveHoldSubject,
			"aggregate.before_version": strconv.FormatUint(p.lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(p.lifecycle.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, p.registration.Operation, archiveHoldSubject, record)
	return kernel.AuditPlan{EventType: p.auditAction, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected",
		RetentionPolicyVersion: p.owner.config.AuditRetentionVersion, BindingDigest: digest, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}, err
}
