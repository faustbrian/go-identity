package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// SSOBreakGlassConsumptionContributor is the closed native recovery owner.
// It must bind authenticated original proof and browser flow, fence current
// tenant, recipient and policy in both protected callbacks, and write the
// consumed pre-auth and restricted session in the same Work. It must never
// issue ordinary authentication or reveal a credential before commit.
type SSOBreakGlassConsumptionContributor interface {
	FeatureCommitContributor
	ValidateSSOBreakGlassConsumption(identity.Command, CapabilityPlan) error
}

// SSOBreakGlassRecoveryEffect is the safe identity and lifetime of a staged
// restricted recovery session. The session owner derives it from the real
// persisted projection and original browser record, never request metadata.
type SSOBreakGlassRecoveryEffect struct {
	SessionID        identity.CommandID
	PreAuthID        identity.PreAuthTransactionID
	IssuanceCommand  identity.CommandID
	CapabilityID     string
	PolicyVersion    uint64
	IssuedAt         time.Time
	ExpiresAt        time.Time
	PreAuthExpiresAt time.Time
}

type ssoBreakGlassRecoveryProgress struct {
	effect    *SSOBreakGlassRecoveryEffect
	finalized bool
}

// SSOBreakGlassRecoveryReservation exposes the exact original grant only
// after provisional capability use in this native Apply. It supplies proof
// metadata, not a committed session, credential, or renewed admission.
func (w Work) SSOBreakGlassRecoveryReservation(owner SSOBreakGlassConsumptionContributor) (CapabilityReservationBinding, error) {
	b, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil || w.state.ssoBreakGlassRecovery == nil || w.state.ssoBreakGlassRecovery.finalized {
		return CapabilityReservationBinding{}, invalidWork()
	}
	p := w.state.execution.reservation.plan
	if !breakGlassConsumeSelected(p.feature) || p.capability == nil || p.ssoBreakGlassConsumption == nil {
		return CapabilityReservationBinding{}, invalidWork()
	}
	return CapabilityReservationBinding{Command: b, Plan: *p.capability, Fingerprint: fingerprint, Generation: generation}, nil
}

// StageSSOBreakGlassRecoveryEffect records the restricted session already
// inserted, with the original browser flow consumed, by the exact native
// owner in this Apply. It performs no domain writes. Replaced scope, duplicate
// staging and extended lifetime poison this Work.
func (w Work) StageSSOBreakGlassRecoveryEffect(ctx context.Context, owner SSOBreakGlassConsumptionContributor, c identity.Command, effect SSOBreakGlassRecoveryEffect) error {
	if err := w.RequireFeatureCommand(ctx, owner, c); err != nil {
		return err
	}
	reserved, err := w.SSOBreakGlassRecoveryReservation(owner)
	if err != nil || w.state.ssoBreakGlassRecovery.effect != nil {
		return w.fail(ctx, invalidWork())
	}
	intent := w.state.execution.reservation.plan.ssoBreakGlassConsumption
	if effect.SessionID != intent.SessionID || effect.PreAuthID != intent.PreAuthID ||
		effect.IssuanceCommand != intent.IssuanceCommandID || effect.CapabilityID != intent.CapabilityID ||
		effect.PolicyVersion != intent.PolicyVersion || !validSSOBreakGlassEffectLifetime(effect, reserved.Plan.ExpiresAt) {
		return w.fail(ctx, invalidWork())
	}
	copy := effect
	w.state.ssoBreakGlassRecovery.effect = &copy
	return nil
}

func validSSOBreakGlassEffectLifetime(e SSOBreakGlassRecoveryEffect, capabilityExpiresAt time.Time) bool {
	return postgresExactTime(e.IssuedAt) && validSSOBreakGlassDeadline(e.ExpiresAt) && validSSOBreakGlassDeadline(e.PreAuthExpiresAt) &&
		e.ExpiresAt.After(e.IssuedAt) && e.ExpiresAt.Sub(e.IssuedAt) <= 5*time.Minute &&
		!e.ExpiresAt.After(e.PreAuthExpiresAt) && !e.ExpiresAt.After(capabilityExpiresAt)
}

func validSSOBreakGlassDeadline(t time.Time) bool {
	// The recovery-session store retains original browser deadlines as text.
	// Only the database-sampled issuance instant has microsecond precision.
	year := t.UTC().Year()
	return !t.IsZero() && year >= 1 && year <= 9999
}

// SSOBreakGlassRecoveryIntent returns the original private effect identities
// to this exact recovery participant so it can verify its own PostgreSQL
// effects. It gives no handle for writes, replay or credential disclosure.
func (w RecoveryWork) SSOBreakGlassRecoveryIntent(owner SSOBreakGlassConsumptionContributor) (identity.CommandBinding, SSOBreakGlassConsumeIntent, error) {
	if w.usable() != nil || !breakGlassConsumeSelected(w.state.plan.feature) || w.state.plan.ssoBreakGlassConsumption == nil ||
		w.state.entry.descriptor != SSOBreakGlassConsumeDescriptor() || !sameParticipant(w.state.entry.contributor, owner) {
		return identity.CommandBinding{}, SSOBreakGlassConsumeIntent{}, invalidWork()
	}
	return w.state.plan.binding, *w.state.plan.ssoBreakGlassConsumption, nil
}

func (c *Coordinator) applySSOBreakGlassConsumption(ctx context.Context, w Work) error {
	if w.state.ssoBreakGlassRecovery != nil {
		return w.fail(ctx, invalidWork())
	}
	if err := c.runCapabilityExecution(ctx, w, false); err != nil {
		return err
	}
	w.state.ssoBreakGlassRecovery = &ssoBreakGlassRecoveryProgress{}
	return nil
}

func (c *Coordinator) finalizeSSOBreakGlassConsumption(w Work) error {
	p := w.state.execution.reservation.plan
	if !breakGlassConsumeSelected(p.feature) {
		return nil
	}
	staged := w.state.ssoBreakGlassRecovery
	if staged == nil || staged.effect == nil || staged.finalized || w.state.featureReceipt == nil {
		return w.fail(w.state.ctx, invalidWork())
	}
	now, err := w.DatabaseTime(w.state.ctx)
	if err != nil {
		return err
	}
	if now.Before(staged.effect.IssuedAt) || !now.Before(staged.effect.ExpiresAt) {
		return w.fail(w.state.ctx, identity.ForbiddenError{})
	}
	if err := c.runCapabilityExecution(w.state.ctx, w, true); err != nil {
		return err
	}
	staged.finalized = true
	return nil
}
