package postgres

import (
	"context"
	"errors"
	"fmt"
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

const adminMFAResetApprovalSubject = "mfa_reset_approval"

// AdminMFAResetApprovalCaptureConfig selects the independent approval policy
// and native custody. ApprovalTTL bounds the committed decision, not session
// validity; a reset must still check the approver's current epoch and policy.
// The authorizer runs inside protected Work and must be bounded and local.
type AdminMFAResetApprovalCaptureConfig struct {
	Coordinator           kernel.CoordinatorConfig
	RequestKeys           kernel.RequestKeyConfig
	Source                SessionServiceConfig
	CSRF                  session.CSRFKey
	PolicyID              string
	PolicyVersion         uint64
	AuditRetentionVersion uint64
	ApprovalTTL           time.Duration
}

func (AdminMFAResetApprovalCaptureConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AdminMFAResetApprovalCaptureConfig(redacted)"))
}

func (AdminMFAResetApprovalCaptureConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AdminMFAResetApprovalCapture is opt-in native preparation. It trusts no
// session observation from a caller, does not execute reset, and has no HTTP
// route. A committed result contains only the opaque approval locator.
type AdminMFAResetApprovalCapture struct {
	pool   *database.Pool
	actors *AdminMFAResetActorSource
	config AdminMFAResetApprovalCaptureConfig
}

func (*AdminMFAResetApprovalCapture) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AdminMFAResetApprovalCapture(redacted)"))
}

func (*AdminMFAResetApprovalCapture) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewAdminMFAResetApprovalCapture borrows the pool and existing owners; it
// neither applies schema nor enables a route. Install the native approval
// custody migration and existing audit/outbox histories before use.
func NewAdminMFAResetApprovalCapture(pool *database.Pool, config AdminMFAResetApprovalCaptureConfig) (*AdminMFAResetApprovalCapture, error) {
	if !scopeID(config.PolicyID) || config.PolicyVersion == 0 || config.AuditRetentionVersion == 0 ||
		config.Coordinator.MaximumDuration < time.Millisecond || config.Coordinator.MaximumDuration > 30*time.Second ||
		config.ApprovalTTL < time.Second || config.ApprovalTTL > 5*time.Minute ||
		config.RequestKeys.Policy.PolicyVersion != config.PolicyVersion || nilIssueDependency(config.RequestKeys.Policy.Authorization) ||
		config.Coordinator.QueryPolicy == nil || config.Coordinator.QueryPolicy.PolicyVersion != config.PolicyVersion ||
		config.Coordinator.AdmissionPolicy == nil || config.Coordinator.AdmissionPolicy.PolicyVersion != config.PolicyVersion {
		return nil, session.ErrInvalidInput
	}
	source, err := NewAdminMFAResetActorSource(pool, config.Source, config.CSRF)
	if err != nil {
		return nil, err
	}
	config.Coordinator = copyRevokeCoordinatorConfig(config.Coordinator)
	owner := &AdminMFAResetApprovalCapture{pool: pool, actors: source, config: config}
	if _, _, _, err := owner.coordinator(&adminMFAResetApprovalPhase{owner: owner}); err != nil {
		return nil, err
	}
	return owner, nil
}

// Capture accepts only the distinct approver's own original cookie and CSRF.
// The same key and intent recover the original decision under current actor
// admission; neither replay nor commit ambiguity can issue a replacement.
func (s *AdminMFAResetApprovalCapture) Capture(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent) (mfa.AdminMFAResetApprovalReference, error) {
	var zero mfa.AdminMFAResetApprovalReference
	if ctx == nil || s == nil || s.actors == nil || key == (identity.IdempotencyKey{}) || intent.Validate() != nil {
		return zero, session.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	actor, err := s.actors.PrepareApproval(call, intent, req, csrf)
	if err != nil {
		return zero, err
	}
	now := s.actors.clock.Now()
	remaining := actor.ValidUntil().Sub(now)
	if remaining <= 0 {
		return zero, identity.ForbiddenError{}
	}
	call, cancelOriginal := context.WithTimeout(call, remaining)
	defer cancelOriginal()

	p := &adminMFAResetApprovalPhase{owner: s, actor: actor, caller: s.caller(intent)}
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
	if err := p.prepare(call, coordinator, registry, intent, approver, now.Add(s.config.ApprovalTTL).UTC().Truncate(time.Microsecond)); err != nil {
		return zero, err
	}
	reservation, result, err := coordinator.ReserveCommand(call, p.binding, p.command, p.plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			// A contender may have published the same keyed decision after
			// the absence read. Recover it; never replace the original cutoff.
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
	return p.committedReference(result)
}

func (s *AdminMFAResetApprovalCapture) coordinator(p *adminMFAResetApprovalPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, *kernel.Repository, error) {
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

func (s *AdminMFAResetApprovalCapture) caller(intent mfa.AdminMFAResetIntent) authorization.DecisionContext {
	spec := intent.Spec()
	scope := "all"
	if spec.Target == mfa.OneFactor {
		scope = "one"
	}
	attrs := authorization.Attributes{"mfa.reset.scope": authorization.StringValue(scope),
		"mfa.reset.administrator":     authorization.StringValue(string(spec.AdministratorID)),
		"mfa.reset.authority-version": authorization.StringValue(strconv.FormatUint(spec.ExpectedAuthorityVersion, 10))}
	if spec.Target == mfa.OneFactor {
		attrs["mfa.reset.factor"] = authorization.StringValue(string(spec.FactorID))
	}
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.PolicyVersion), Request: authorization.Request{
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(spec.ApproverID)},
		Action:  authorization.Action(adminMFAResetApprovalAction), Tenant: authorization.TenantID(spec.TenantID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(spec.UserID)}, Attributes: attrs,
	}}
}

func (s *AdminMFAResetApprovalCapture) allow(ctx context.Context, caller authorization.DecisionContext) error {
	return (&IssueExecutor{authorize: s.config.RequestKeys.Policy.Authorization, clock: s.actors.clock}).allow(ctx, caller)
}
