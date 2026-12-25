package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type privacyArchiveHoldPhase struct {
	owner        *PrivacyArchiveHoldAdministrator
	observed     session.GetResult
	actor        session.SessionSpec
	csrf         session.CSRFToken
	caller       authorization.DecisionContext
	registration kernel.FeatureRegistration
	lifecycle    kernel.LifecyclePlan
	auditAction  string
	audit        kernel.AuditPlan
	binding      identity.CommandBinding
	command      identity.Command
	plan         kernel.CommandPlan
}

var _ kernel.FeatureCommitContributor = (*privacyArchiveHoldPhase)(nil)

const archiveHoldTOTPMaximumAge = 15 * time.Minute

func (*privacyArchiveHoldPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.PrivacyArchiveHoldPlaceRegistration().Contributor
}

func (*privacyArchiveHoldPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.PrivacyArchiveHoldPlaceRegistration().Operation, kernel.PrivacyArchiveHoldReleaseRegistration().Operation}
}

func (p *privacyArchiveHoldPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command ||
		plan.Feature == nil || *plan.Feature != p.registration || plan.SubjectType != archiveHoldSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle || len(plan.Audits) != 1 || plan.Audits[0] != p.audit {
		return identity.ForbiddenError{}
	}
	return nil
}

func requireFreshArchiveHoldActor(observed session.GetResult, now time.Time) error {
	if err := requireFreshPrivacyDownloadSession(observed, now); err != nil {
		return err
	}
	// The TOTP VerifiedAt is database time; NewSession keeps it at or before
	// IssuedAt, so judging at the session's instant leaves only the age.
	at, err := observed.Session.DeadlineInstant(now)
	if err != nil {
		return identity.ForbiddenError{}
	}
	factor, err := observed.Session.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" || at.Sub(factor.VerifiedAt) >= archiveHoldTOTPMaximumAge {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *privacyArchiveHoldPhase) originalWindow(ctx context.Context) (context.Context, context.CancelFunc, error) {
	remember, err := p.actor.Remember.Bindings()
	factor, factorErr := p.observed.Session.MFAAuthentication().Bindings()
	if err != nil || factorErr != nil {
		return nil, nil, identity.ForbiddenError{}
	}
	return archiveHoldOriginalWindow(ctx, p.owner.config.Source.Validation.Clock.Now(), p.observed.ValidUntil(),
		p.actor.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(archiveHoldTOTPMaximumAge))
}

func archiveHoldOriginalWindow(ctx context.Context, now, observation, password, factor time.Time) (context.Context, context.CancelFunc, error) {
	if cause := identity.CallerCause(ctx); cause != nil {
		return nil, nil, cause
	}
	remaining := earliestAdminRevokeDeadline(observation, password, factor).Sub(now)
	if remaining <= 0 {
		return nil, nil, identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, remaining)
	return bounded, cancel, nil
}

func (p *privacyArchiveHoldPhase) requireCurrent(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, registration, life, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || registration != p.registration || life != p.lifecycle {
		return identity.ForbiddenError{}
	}
	actorBinding := b
	actorBinding.UserID = p.actor.UserID
	cfg, original := p.owner.config, p.observed.Session
	directory, credential, policy, err := OriginalMFAPasswordSessionAdmission(cfg.Source.Profile, original, actorBinding)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if err := w.LockPrivacyArchiveHoldSubjects(ctx, p, c); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return identity.ForbiddenError{}
	}
	if err := mfapg.RequirePrivacyArchiveHoldActorTOTPSessionFactor(ctx, w, p, c, p.actor.UserID, factor.FactorID,
		mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := RequireCSRF(ctx, w, cfg.Source.Repository, original, p.csrf, cfg.CSRF); err != nil {
		return err
	}
	if err := p.owner.allow(ctx, p.caller); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return requireFreshArchiveHoldActor(p.observed, now)
}

func (p *privacyArchiveHoldPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.requireCurrent(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return w.ApplyPrivacyArchiveHold(ctx, p, c, p.owner.config.EvidenceKeys)
}

func (p *privacyArchiveHoldPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.requireCurrent(ctx, w, c)
}

func (p *privacyArchiveHoldPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || registration != p.registration || life != p.lifecycle {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// No session or independently committing domain mutation occurs. The
	// separate fail-closed storage fence never establishes a primary outcome.
	return kernel.RecoveryNotCommitted, nil
}

func (p *privacyArchiveHoldPhase) execute(ctx context.Context, coordinator *kernel.Coordinator, holding bool) (identity.CommandResult, error) {
	var zero identity.CommandResult
	reservation, receipt, err := coordinator.ReserveCommand(ctx, p.binding, p.command, p.plan)
	if err != nil {
		return zero, err
	}
	if reservation != (kernel.Reservation{}) {
		if err := p.eligible(ctx); err != nil {
			return zero, err
		}
		if holding {
			if err := p.transitionFence(ctx, true); err != nil {
				return zero, err
			}
			if err := p.eligible(ctx); err != nil {
				return zero, err
			}
		}
		receipt, err = p.commit(ctx, coordinator, reservation)
		if err != nil {
			return zero, err
		}
	}
	switch receipt.Outcome {
	case identity.CommitOutcomeInProgress:
		return zero, identity.InProgressError{CommandID: p.binding.CommandID, RetryAfter: receipt.RetryAfter}
	case identity.CommitOutcomeNotCommitted:
		return zero, identity.NotCommittedError{CommandID: p.binding.CommandID}
	case identity.CommitOutcomeCommitted:
		if receipt.Binding != p.binding || receipt.Feature == nil || receipt.Feature.Operation != p.registration.Operation ||
			receipt.Feature.BeforeVersion != p.lifecycle.BeforeVersion || receipt.Feature.AfterVersion != p.lifecycle.AfterVersion || receipt.AuditEventID == "" {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
	default:
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if err := p.eligible(ctx); err != nil {
		return zero, err
	}
	if !holding {
		if err := coordinator.ConfirmPrivacyArchiveHoldRelease(ctx, receipt); err != nil {
			return zero, err
		}
		if err := p.eligible(ctx); err != nil {
			return zero, err
		}
		if err := p.transitionFence(ctx, false); err != nil {
			return zero, err
		}
		if err := p.eligible(ctx); err != nil {
			return zero, err
		}
	}
	return receipt, nil
}

func (p *privacyArchiveHoldPhase) eligible(ctx context.Context) error {
	if err := p.owner.allow(ctx, p.caller); err != nil {
		return err
	}
	return requireFreshArchiveHoldActor(p.observed, p.owner.config.Source.Validation.Clock.Now())
}

func (p *privacyArchiveHoldPhase) transitionFence(ctx context.Context, held bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := p.owner.config.Fence(ctx, p.binding.TenantID, p.binding.UserID, p.lifecycle.BeforeVersion, held)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *privacyArchiveHoldPhase) commit(ctx context.Context, coordinator *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		result, abortErr := coordinator.Abort(w, err)
		if result.Outcome == identity.CommitOutcomeUnknown {
			return identity.CommandResult{}, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		if abortErr != nil {
			return identity.CommandResult{}, abortErr
		}
		return identity.CommandResult{}, err
	}
	result, err := coordinator.Commit(w, provisional)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return identity.CommandResult{}, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}
