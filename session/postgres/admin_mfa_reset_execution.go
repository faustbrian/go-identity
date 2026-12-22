package postgres

import (
	"context"
	"errors"
	"fmt"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// AdminMFAResetExecutor owns one explicit native reset composition. Capture
// and execution borrow the same policy revision and pool, but the initiator
// supplies only the opaque approval reference. No credentials are exchanged
// between actors and this executor never issues recovery material or a session.
type AdminMFAResetExecutor struct {
	capture  *AdminMFAResetApprovalCapture
	cascade  kernel.FactorResetCascadePolicy
	profiles mfapg.FactorProfiles
	keys     *webauthnpg.Store
}

func (*AdminMFAResetExecutor) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AdminMFAResetExecutor(redacted)"))
}

func (*AdminMFAResetExecutor) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewAdminMFAResetExecutor borrows the exact approval owner and frozen cascade
// policy, without creating a transaction, applying schema or enabling HTTP.
// The caller must install both selected approval and cascade histories.
func NewAdminMFAResetExecutor(capture *AdminMFAResetApprovalCapture, cascade kernel.FactorResetCascadePolicy) (*AdminMFAResetExecutor, error) {
	if capture == nil || capture.actors == nil || cascade == (kernel.FactorResetCascadePolicy{}) {
		return nil, session.ErrInvalidInput
	}
	s := &AdminMFAResetExecutor{capture: capture, cascade: cascade}
	if _, _, err := s.coordinator(&adminMFAResetPhase{owner: s}); err != nil {
		return nil, err
	}
	return s, nil
}

// NewAdminMFAResetExecutorWithSecurityKeys is NewAdminMFAResetExecutor for a
// deployment that selected security-key factors: profiles must be the same
// FactorProfiles every MFA owner uses (SecurityKeys set) and keys the native
// WebAuthn store. An all-factor or one-factor reset then also erases confirmed
// security-key factors and revokes their protocol credentials in the same
// Work, so an administrator can recover a security-key account.
func NewAdminMFAResetExecutorWithSecurityKeys(capture *AdminMFAResetApprovalCapture, cascade kernel.FactorResetCascadePolicy, profiles mfapg.FactorProfiles, keys *webauthnpg.Store) (*AdminMFAResetExecutor, error) {
	if keys == nil || !profiles.SecurityKeys {
		return nil, session.ErrInvalidInput
	}
	s, err := NewAdminMFAResetExecutor(capture, cascade)
	if err != nil {
		return nil, err
	}
	s.profiles, s.keys = profiles, keys
	return s, nil
}

// Execute authenticates the initiating administrator's own cookie/CSRF. The
// verified recovery channel is selected by the native composition, not by an
// untrusted address. Retry uses only the original keyed journal, not a new
// approval reservation, factor change or session disposition.
func (s *AdminMFAResetExecutor) Execute(ctx context.Context, req session.GetRequest, csrf session.CSRFToken, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent, approval mfa.AdminMFAResetApprovalReference, recovery kernel.AdminMFAResetRecoveryChannel) (mfa.AdminMFAResetResult, error) {
	var zero mfa.AdminMFAResetResult
	if ctx == nil || s == nil || s.capture == nil || key == (identity.IdempotencyKey{}) ||
		intent.Validate() != nil || approval.Validate() != nil {
		return zero, session.ErrInvalidInput
	}
	call, cancel := context.WithTimeout(ctx, s.capture.config.Coordinator.MaximumDuration)
	defer cancel()
	actor, err := s.capture.actors.PrepareReset(call, intent, req, csrf)
	if err != nil {
		return zero, err
	}
	remaining := actor.ValidUntil().Sub(s.capture.actors.clock.Now())
	if remaining <= 0 {
		return zero, identity.ForbiddenError{}
	}
	call, cancelOriginal := context.WithTimeout(call, remaining)
	defer cancelOriginal()

	approver := s.capture.caller(intent)
	initiator := approver.Clone()
	initiator.Request.Subject.ID = authorization.SubjectID(intent.Spec().AdministratorID)
	initiator.Request.Action = authorization.Action(adminMFAResetAction)
	p := &adminMFAResetPhase{owner: s, actor: actor, initiator: initiator, approver: approver,
		intent: intent, approval: approval, recovery: recovery}
	if err := s.capture.allow(call, p.initiator); err != nil {
		return zero, err
	}
	coordinator, registry, err := s.coordinator(p)
	if err != nil {
		return zero, err
	}
	if err := p.resolve(call, coordinator, key); err != nil {
		return zero, err
	}
	prior, err := coordinator.ObserveCommandAdmission(call, p.query(), p.initiator)
	if err != nil {
		return zero, err
	}
	if prior.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	if !prior.Absent {
		return p.recover(call, coordinator)
	}
	if err := p.prepare(coordinator, registry); err != nil {
		return zero, err
	}
	reservation, result, err := coordinator.ReserveCommand(call, p.binding, p.command, p.plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			return p.recover(call, coordinator)
		}
		return zero, err
	}
	if reservation != (kernel.Reservation{}) {
		result, err = p.commit(call, coordinator, reservation)
		if err != nil && result.Outcome == identity.CommitOutcomeInvalid {
			return zero, err
		}
	}
	return adminMFAResetResult(p.query(), result, err)
}

// Recover reads the original result through the current authorized command
// query policy. Historical result access never replays approval or requires
// the obsolete initiating session and CSRF.
func (s *AdminMFAResetExecutor) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (mfa.AdminMFAResetResult, error) {
	if ctx == nil || s == nil || s.capture == nil || q.OperationID != adminMFAResetAction ||
		q.ActorKind != authorization.SubjectUser || q.UserID == "" || q.RecordID != string(q.UserID) || q.AnonymousFlowID != "" || q.LinkMode != 0 {
		return mfa.AdminMFAResetResult{}, session.ErrInvalidInput
	}
	p := &adminMFAResetPhase{owner: s, initiator: caller}
	coordinator, _, err := s.coordinator(p)
	if err != nil {
		return mfa.AdminMFAResetResult{}, err
	}
	result, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	return adminMFAResetResult(q, result, err)
}

func (s *AdminMFAResetExecutor) coordinator(p *adminMFAResetPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	cfg, pool := s.capture.config, s.capture.pool
	users, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: cfg.Coordinator.MaximumDuration})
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{users, audits, outbox, p})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(pool, registry, cfg.Coordinator, cfg.RequestKeys)
	return coordinator, registry, err
}

func adminMFAResetResult(q identity.RecoveryQuery, result identity.CommandResult, err error) (mfa.AdminMFAResetResult, error) {
	var zero mfa.AdminMFAResetResult
	if result.Outcome == identity.CommitOutcomeInvalid && err != nil {
		return zero, err
	}
	b := result.Binding
	if result.Validate() != nil || b.CommandID != q.CommandID || b.TenantID != q.TenantID || b.UserID != q.UserID ||
		b.ActorID != q.ActorID || b.ActorKind != q.ActorKind || b.RecordID != q.RecordID || b.OperationID != q.OperationID ||
		result.Feature == nil || result.Feature.Operation != adminMFAResetSessionOperation() {
		return zero, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	mapped := mfa.AdminMFAResetResult{CommandID: q.CommandID, Outcome: result.Outcome}
	if result.Outcome == identity.CommitOutcomeCommitted {
		mapped.AuthorityVersion = result.Feature.AfterVersion
	}
	if mapped.Validate() != nil {
		return zero, identity.UnknownCommitError{CommandID: q.CommandID}
	}
	return mapped, err
}
