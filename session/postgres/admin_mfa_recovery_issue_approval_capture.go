package postgres

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

const adminMFARecoveryIssueApprovalSubject = "mfa_recovery_issue_approval"

// AdminMFARecoveryIssueApprovalCaptureConfig explicitly selects independent
// recovery-issue approval capture, not issuance. ApprovalTTL is one second to
// five minutes and cannot outlive the original approver actor's validity. Native
// session/custody, identity, request-key, protected audit and outbox histories
// must already match their actual owners. The current policy provider must be
// bounded/local and safe inside protected Work; dependencies remain borrowed.
type AdminMFARecoveryIssueApprovalCaptureConfig struct {
	Coordinator           kernel.CoordinatorConfig
	RequestKeys           kernel.RequestKeyConfig
	Source                SessionServiceConfig
	CSRF                  session.CSRFKey
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	ApprovalTTL           time.Duration
}

// AdminMFARecoveryIssueApprovalCapture is opt-in native approval custody, not
// an HTTP route, recovery issuer, reset executor or delivery owner. It accepts
// no caller-constructed session observation. Only its separately authenticated
// approver's opaque purpose-bound locator is returned after committed capture.
type AdminMFARecoveryIssueApprovalCapture struct {
	pool   *database.Pool
	actors *AdminMFARecoveryIssueActorSource
	config AdminMFARecoveryIssueApprovalCaptureConfig
}

// NewAdminMFARecoveryIssueApprovalCapture borrows actual existing owners and
// performs no IO, migration, route selection or capability issuance.
func NewAdminMFARecoveryIssueApprovalCapture(pool *database.Pool, config AdminMFARecoveryIssueApprovalCaptureConfig) (*AdminMFARecoveryIssueApprovalCapture, error) {
	if !scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.AuditRetentionVersion == 0 ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second ||
		config.ApprovalTTL < time.Second || config.ApprovalTTL > 5*time.Minute ||
		config.RequestKeys.Policy.PolicyVersion != config.PolicyVersion || nilIssueDependency(config.RequestKeys.Policy.Authorization) ||
		config.Coordinator.QueryPolicy == nil || config.Coordinator.QueryPolicy.PolicyVersion != config.PolicyVersion ||
		config.Coordinator.AdmissionPolicy == nil || config.Coordinator.AdmissionPolicy.PolicyVersion != config.PolicyVersion {
		return nil, session.ErrInvalidInput
	}
	actors, err := NewAdminMFARecoveryIssueActorSource(pool, config.Source, config.CSRF)
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	s := &AdminMFARecoveryIssueApprovalCapture{pool: pool, actors: actors, config: config}
	if _, _, _, err := s.coordinator(&adminMFARecoveryIssueApprovalCapturePhase{owner: s}); err != nil {
		return nil, err
	}
	return s, nil
}

// Capture admits only the distinct non-target approver's own real cookie/CSRF.
// Same-key exact intent replays the original capture and never selects a fresh
// approver epoch or deadline. A terminal journal alone does not fabricate a
// locator: native retained original storage must also resolve. The returned
// historical locator is not present approval, reset-commit proof or permission
// to issue a capability; the actual issue operation must fence those facts.
func (s *AdminMFARecoveryIssueApprovalCapture) Capture(ctx context.Context, request session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFARecoveryIssueIntent) (mfa.AdminMFARecoveryIssueApprovalReference, error) {
	var zero mfa.AdminMFARecoveryIssueApprovalReference
	if ctx == nil || s == nil || s.actors == nil || key == (identity.IdempotencyKey{}) || intent.Validate() != nil {
		return zero, session.ErrInvalidInput
	}
	call, stop := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer stop()
	actor, err := s.actors.PrepareApproval(call, intent, request, csrf)
	if err != nil {
		return zero, err
	}
	now := s.actors.clock.Now()
	remaining := actor.ValidUntil().Sub(now)
	if remaining <= 0 {
		return zero, identity.ForbiddenError{}
	}
	call, stopOriginal := context.WithTimeout(call, remaining)
	defer stopOriginal()
	p := &adminMFARecoveryIssueApprovalCapturePhase{owner: s, actor: actor, caller: s.caller(intent)}
	if err := s.allow(call, p.caller); err != nil {
		return zero, err
	}
	coordinator, registry, users, err := s.coordinator(p)
	if err != nil {
		return zero, err
	}
	if err := p.resolve(call, coordinator, key, intent); err != nil {
		return zero, err
	}
	prior, err := coordinator.ObserveCommandAdmission(call, p.query(), p.caller)
	if err != nil {
		return zero, err
	}
	if prior.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	if !prior.Absent {
		return p.recover(call, coordinator)
	}
	approver, err := users.Get(call, identity.GetUserQuery{TenantID: p.binding.TenantID, UserID: identity.UserID(p.binding.ActorID)})
	if err != nil {
		return zero, err
	}
	until := now.Add(s.config.ApprovalTTL)
	if original := actor.ValidUntil(); original.Before(until) {
		until = original
	}
	until = until.UTC().Truncate(time.Microsecond)
	if err := p.prepare(call, coordinator, registry, intent, approver, until); err != nil {
		return zero, err
	}
	reservation, result, err := coordinator.ReserveCommand(call, p.binding, p.command, p.plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			// An exact contender may have committed after the absence read.
			// Recover that original; never replace the frozen cutoff.
			return p.recover(call, coordinator)
		}
		return zero, err
	}
	if reservation != (kernel.Reservation{}) {
		result, err = p.commit(call, coordinator, reservation)
		if err != nil {
			return zero, err
		}
	}
	return p.committedReference(call, coordinator, result)
}

func (s *AdminMFARecoveryIssueApprovalCapture) coordinator(p *adminMFARecoveryIssueApprovalCapturePhase) (*kernel.Coordinator, *kernel.ContributorRegistry, *kernel.Repository, error) {
	users, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: s.config.Coordinator.MaximumDuration})
	if err != nil {
		return nil, nil, nil, err
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, nil, err
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{users, audits, outbox, p})
	if err != nil {
		return nil, nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	return coordinator, registry, users, err
}

func (s *AdminMFARecoveryIssueApprovalCapture) caller(intent mfa.AdminMFARecoveryIssueIntent) authorization.DecisionContext {
	i := intent.Spec()
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.PolicyVersion), Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(i.ApproverID)},
		Action:  authorization.Action(adminMFARecoveryIssueApprovalAction), Tenant: authorization.TenantID(i.TenantID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(i.UserID)},
		Attributes: authorization.Attributes{
			"mfa.recovery.issue.administrator":            authorization.StringValue(string(i.AdministratorID)),
			"mfa.recovery.issue.reset-command":            authorization.StringValue(string(i.ResetCommandID)),
			"mfa.recovery.issue.factor-authority-version": authorization.StringValue(strconv.FormatUint(i.ResetFactorAuthorityVersion, 10)),
			"mfa.recovery.issue.cascade":                  authorization.StringValue(string(i.ResetCascadeID)),
			"mfa.recovery.issue.cascade-generation":       authorization.StringValue(strconv.FormatUint(i.ResetCascadeGeneration, 10)),
			"mfa.recovery.issue.identifier":               authorization.StringValue(string(i.IdentifierID)),
			"mfa.recovery.issue.identifier-kind":          authorization.StringValue(string(i.IdentifierKind)),
			"mfa.recovery.issue.identifier-version":       authorization.StringValue(strconv.FormatUint(i.IdentifierVersion, 10)),
			"mfa.recovery.issue.verification-version":     authorization.StringValue(strconv.FormatUint(i.VerificationVersion, 10)),
		},
	}}
}

func (s *AdminMFARecoveryIssueApprovalCapture) allow(ctx context.Context, caller authorization.DecisionContext) error {
	return (&IssueExecutor{authorize: s.config.RequestKeys.Policy.Authorization, clock: s.actors.clock}).allow(ctx, caller)
}

func (AdminMFARecoveryIssueApprovalCaptureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueApprovalCaptureConfig(redacted)"))
}
func (AdminMFARecoveryIssueApprovalCaptureConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueApprovalCaptureConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AdminMFARecoveryIssueApprovalCaptureConfig) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueApprovalCaptureConfig(redacted)")
}
func (*AdminMFARecoveryIssueApprovalCapture) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AdminMFARecoveryIssueApprovalCapture(redacted)"))
}
func (*AdminMFARecoveryIssueApprovalCapture) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*AdminMFARecoveryIssueApprovalCapture) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (*AdminMFARecoveryIssueApprovalCapture) LogValue() slog.Value {
	return slog.StringValue("postgres.AdminMFARecoveryIssueApprovalCapture(redacted)")
}
