package postgres

import (
	"context"
	"fmt"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const auditRetentionPolicyRecord = "deployment"
const auditRetentionPolicySubject = "audit_retention_policy"

// AuditRetentionPolicyAdministratorConfig selects a native online updater.
// RequestKeys supplies the current trusted policy for the deployment target,
// request-key mapping, native admission observation, and receipt recovery.
// Policy evaluation must be bounded and local: the update rechecks it in Work.
type AuditRetentionPolicyAdministratorConfig struct {
	Source      SessionServiceConfig
	Coordinator kernel.CoordinatorConfig
	RequestKeys kernel.RequestKeyConfig
	CSRF        session.CSRFKey
	PolicyID    string
	Reasons     []string
}

func (AuditRetentionPolicyAdministratorConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditRetentionPolicyAdministratorConfig(redacted)"))
}

func (AuditRetentionPolicyAdministratorConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditRetentionPolicyAdministrator borrows a primary pool, ordinary MFA
// session reader, and genuine Audit policy store. It owns neither startup
// policy initialization, archive pruning, nor HTTP routing.
type AuditRetentionPolicyAdministrator struct {
	pool   *database.Pool
	source *session.SessionService
	store  *auditpg.RetentionPolicyStore
	config AuditRetentionPolicyAdministratorConfig
}

func (*AuditRetentionPolicyAdministrator) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditRetentionPolicyAdministrator(redacted)"))
}

// NewAuditRetentionPolicyAdministrator composes the password/TOTP operator
// after the native policy migrations and explicit grants are installed. It
// validates configuration without initializing or changing the policy.
func NewAuditRetentionPolicyAdministrator(pool *database.Pool, config AuditRetentionPolicyAdministratorConfig) (*AuditRetentionPolicyAdministrator, error) {
	if pool == nil || !scopeID(config.PolicyID) || config.RequestKeys.Policy.PolicyVersion == 0 ||
		nilIssueDependency(config.RequestKeys.Policy.Authorization) || config.CSRF.Version() == 0 ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second {
		return nil, session.ErrInvalidInput
	}
	source, err := NewMFAPasswordSessionService(pool, config.Source)
	if err != nil {
		return nil, err
	}
	store, err := auditpg.NewRetentionPolicyStore(pool.Raw())
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	config.Reasons = slices.Clone(config.Reasons)
	policy := config.RequestKeys.Policy
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &policy, &policy
	owner := &AuditRetentionPolicyAdministrator{pool: pool, source: source, store: store, config: config}
	if _, _, _, err := owner.coordinator(&auditRetentionPolicyAdmission{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// AuditRetentionPolicyUpdateRequest carries the complete proposal and original
// same-key session intent. The actor is always derived from the native cookie.
type AuditRetentionPolicyUpdateRequest struct {
	Source   session.GetRequest
	CSRF     session.CSRFToken
	Key      identity.IdempotencyKey
	Proposal auditpg.RetentionPolicyUpdate
}

func (AuditRetentionPolicyUpdateRequest) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AuditRetentionPolicyUpdateRequest(redacted)"))
}

func (AuditRetentionPolicyUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Update accepts one new revision, or recovers the original committed receipt
// for the same key and intent. Admission never recreates a prior command from
// the current active policy. An uncertain commit does not imply activation.
func (s *AuditRetentionPolicyAdministrator) Update(ctx context.Context, req AuditRetentionPolicyUpdateRequest) (identity.CommandResult, error) {
	return s.update(ctx, req, nil)
}

// UpdateWithAdmission invokes a trusted transport's admission callback once for
// the original verified actor after fresh password/TOTP, CSRF and deployment
// policy checks, before constructing the coordinator or resolving request keys.
// The synchronous callback must honor the original bounded context; it cannot
// renew the authentication window or grant write authority. Nil is invalid,
// denial is propagated unchanged, and panic is contained as ErrUnavailable.
// Admission is not retained and runs again on a separately authenticated retry.
func (s *AuditRetentionPolicyAdministrator) UpdateWithAdmission(ctx context.Context, req AuditRetentionPolicyUpdateRequest, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	if admit == nil {
		return identity.CommandResult{}, session.ErrInvalidInput
	}
	return s.update(ctx, req, admit)
}

func (s *AuditRetentionPolicyAdministrator) update(ctx context.Context, req AuditRetentionPolicyUpdateRequest, admit func(context.Context, identity.UserID) error) (out identity.CommandResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = identity.CommandResult{}, session.ErrUnavailable
		}
	}()
	if s == nil || s.source == nil || ctx == nil || req.Source.Credential.Kind() != session.CredentialCookie ||
		!validAuditRetentionProposal(req.Proposal) || !slices.Contains(s.config.Reasons, req.Proposal.Reason) {
		return out, session.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	admission, window, stop, err := s.admit(bounded, req)
	if err != nil {
		return out, err
	}
	defer stop()
	if admit != nil {
		if err := admit(window, admission.actor.UserID); err != nil {
			return out, err
		}
		if err := admission.eligible(window); err != nil {
			return out, err
		}
	}
	coordinator, registry, phase, err := s.coordinator(admission)
	if err != nil {
		return out, err
	}
	return admission.execute(window, req, coordinator, registry, phase)
}

func validAuditRetentionProposal(proposal auditpg.RetentionPolicyUpdate) bool {
	const day = 24 * time.Hour
	const maximum = 7 * 365 * day
	boundary := proposal.EffectiveBoundary.UTC()
	return proposal.ExpectedVersion > 0 && proposal.ExpectedVersion < ^uint64(0) &&
		proposal.Standard >= 90*day && proposal.Standard <= maximum && proposal.Protected >= 365*day && proposal.Protected <= maximum &&
		!boundary.IsZero() && boundary.Year() >= 1 && boundary.Year() <= 9999 && boundary.Nanosecond()%1000 == 0
}

func (s *AuditRetentionPolicyAdministrator) admit(ctx context.Context, req AuditRetentionPolicyUpdateRequest) (*auditRetentionPolicyAdmission, context.Context, context.CancelFunc, error) {
	observed, err := s.source.Get(ctx, req.Source)
	if err != nil {
		return nil, nil, nil, err
	}
	now := s.config.Source.Validation.Clock.Now()
	if err := requireFreshArchiveHoldActor(observed, now); err != nil {
		return nil, nil, nil, err
	}
	actor, err := observed.Session.Bindings()
	if err != nil || actor.TenantID != req.Source.TenantID || observed.Session.CSRFState().Check(
		session.CSRFBinding{TenantID: actor.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version}, req.CSRF, s.config.CSRF) != nil {
		return nil, nil, nil, identity.ForbiddenError{}
	}
	remember, rememberErr := actor.Remember.Bindings()
	factor, factorErr := observed.Session.MFAAuthentication().Bindings()
	if rememberErr != nil || factorErr != nil {
		return nil, nil, nil, identity.ForbiddenError{}
	}
	window, stop, err := archiveHoldOriginalWindow(ctx, now, observed.ValidUntil(), actor.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(archiveHoldTOTPMaximumAge))
	if err != nil {
		return nil, nil, nil, err
	}
	operation := kernel.AuditRetentionPolicyUpdateRegistration().Operation
	caller := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(s.config.RequestKeys.Policy.PolicyVersion),
		Request: authorization.Request{Tenant: authorization.TenantID(actor.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor.UserID)},
			Action: authorization.Action(operation.OperationID), Resource: authorization.Resource{Type: auditRetentionPolicySubject, ID: auditRetentionPolicyRecord}},
	}
	p := &auditRetentionPolicyAdmission{owner: s, observed: observed, actor: actor, csrf: req.CSRF, caller: caller}
	if err := p.eligible(window); err != nil {
		stop()
		return nil, nil, nil, err
	}
	return p, window, stop, nil
}

func (s *AuditRetentionPolicyAdministrator) coordinator(p *auditRetentionPolicyAdmission) (*kernel.Coordinator, *kernel.ContributorRegistry, *auditpg.RetentionPolicyUpdateContributor, error) {
	domain, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.config.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, nil, err
	}
	phase, err := auditpg.NewGuardedRetentionPolicyUpdateContributor(auditpg.RetentionPolicyUpdateConfig{Audit: auditpg.Config{}, Reasons: s.config.Reasons}, p.requireCurrent)
	if err != nil {
		return nil, nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, phase, outbox})
	if err != nil {
		return nil, nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	return coordinator, registry, phase, err
}
