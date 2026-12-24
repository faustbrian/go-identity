package passwordpostgres

import (
	"context"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
)

// Invocation-local state belongs to one synchronous native operation. No Work,
// code verdict, mutable authorization or independently persisted intent is kept.
type firstPasswordPhase struct {
	service       *firstPasswordService
	expected      identity.Command
	intent        kernel.FirstPasswordIntent
	confirmation  otppg.FirstPasswordConfirmation
	factorVersion uint64
	enrolled      bool
	caller        authorization.DecisionContext
	scope         risk.Context
	facts         []risk.Signal
	otp           kernel.OTPAttemptPlan
	counters      kernel.CommandCounterPlan
}

var _ kernel.FirstPasswordContributor = (*firstPasswordPhase)(nil)
var _ kernel.FeatureInputAdmissionContributor = (*firstPasswordPhase)(nil)

func (*firstPasswordPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.FirstPasswordRegistration().Contributor
}

func (*firstPasswordPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.FirstPasswordRegistration().Operation}
}

func (p *firstPasswordPhase) matches(c identity.Command) bool {
	return p != nil && p.service != nil && p.expected != (identity.Command{}) && c == p.expected
}

func (p *firstPasswordPhase) FirstPassword(c identity.Command) (kernel.FirstPasswordIntent, error) {
	if !p.matches(c) || p.factorVersion == 0 || p.enrolled {
		return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
	}
	if _, err := p.service.repository.firstPasswordMaterial(c, p.intent); err != nil {
		return kernel.FirstPasswordIntent{}, err
	}
	spec, _ := c.PasswordFirstSetFeature()
	if err := firstPasswordOriginalSession(spec); err != nil {
		return kernel.FirstPasswordIntent{}, err
	}
	return p.intent, nil
}

func (p *firstPasswordPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if _, err := p.FirstPassword(c); err != nil {
		return err
	}
	if plan.Feature == nil || *plan.Feature != kernel.FirstPasswordRegistration() || plan.SubjectType != "credential" || plan.OTP == nil || *plan.OTP != p.otp || p.otp.Mode != kernel.OTPConsume || plan.CommandCounters == nil || *plan.CommandCounters != p.counters || plan.Capability != nil || plan.CapabilityIssuance != nil || plan.CaptchaEvidence != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}) || len(plan.Audits) != 1 {
		return password.ErrPasswordWork
	}
	audit := plan.Audits[0]
	if audit.EventType != "identity.password.set" || !audit.Required || audit.RequiredRecordCount != 1 || audit.RetentionClass != "protected" {
		return password.ErrPasswordWork
	}
	return p.service.c.Counters.ValidateCommandCounters(c, p.counters)
}

func (p *firstPasswordPhase) prepareHash(ctx context.Context, candidate primitive.Secret) (primitive.EncodedHash, error) {
	screening := p.service.c.Screening
	collect := screening.Collect
	screening.Collect = func(ctx context.Context, scope risk.Context, candidate primitive.Secret) ([]risk.Signal, error) {
		facts, err := collect(ctx, scope, candidate)
		if err == nil {
			p.facts = slices.Clone(facts)
		}
		return facts, err
	}
	preparer, err := password.NewHashPreparer(screening)
	if err != nil {
		return primitive.EncodedHash{}, err
	}
	hash, _, err := preparer.PrepareProtected(ctx, candidate, p.scope)
	return hash, err
}

func (p *firstPasswordPhase) current(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.matches(c) {
		return password.ErrPasswordWork
	}
	if err := w.RequireFirstPasswordCommand(ctx, p, c); err != nil {
		return err
	}
	spec, _ := c.PasswordFirstSetFeature()
	if err := p.service.authorize(ctx, p.caller, spec.Binding); err != nil {
		return err
	}
	if err := p.confirmation.Admit(ctx, w, p, c); err != nil {
		return err
	}
	if _, err := mfapg.RequireFirstPasswordFactors(ctx, w, p, c, p.factorVersion); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	scope, err := assessmentScope(p.scope, now, p.facts)
	if err != nil {
		return identity.ForbiddenError{}
	}
	assessment, err := p.service.c.Screening.Policy.AssessProtectedProviders(ctx, scope, p.facts)
	if err != nil {
		return err
	}
	if assessment.Decision.Action != risk.Allow {
		return identity.ForbiddenError{}
	}
	return nil
}

// The coordinator borrows this exact owner before wrong-code charging and
// correct-code reservation. No mutation, password work or provider IO runs here.
func (p *firstPasswordPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.current(ctx, w, c)
}

func (p *firstPasswordPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.current(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.service.repository.applyFirstPasswordMaterial(ctx, w, p, c, p.intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.current(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.FirstPasswordRegistration().Operation, AfterVersion: 1}, nil
}

func (p *firstPasswordPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.current(ctx, w, c); err != nil {
		return err
	}
	return p.service.repository.checkFirstPasswordMaterialCommit(ctx, w, p, c, p.intent)
}

// There is deliberately no native first-password journal. The original kernel
// receipt proves terminal outcomes; current absence cannot prove noncommit after
// later removal/erasure. Unanimity stays conservative for an interrupted owner.
func (*firstPasswordPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
