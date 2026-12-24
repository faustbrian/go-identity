package passwordpostgres

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

// Every field belongs to one synchronous invocation. The final checker retains
// original proof verification custody, never Work or a renewable authority lease.
type oauthFirstPasswordPhase struct {
	service  *oauthFirstPasswordService
	expected identity.Command
	intent   kernel.FirstPasswordIntent
	original session.Session
	record   auth.SignedReauthenticationRecord
	csrf     session.CSRFToken
	origin   string
	caller   authorization.DecisionContext
	scope    risk.Context
	facts    []risk.Signal
	counters kernel.CommandCounterPlan
	until    time.Time
	final    func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
}

var _ kernel.OAuthFirstPasswordContributor = (*oauthFirstPasswordPhase)(nil)

func (*oauthFirstPasswordPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.OAuthFirstPasswordRegistration().Contributor
}
func (*oauthFirstPasswordPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.OAuthFirstPasswordRegistration().Operation}
}
func (p *oauthFirstPasswordPhase) matches(c identity.Command) bool {
	return p != nil && p.service != nil && p.expected != (identity.Command{}) && c == p.expected
}

func (p *oauthFirstPasswordPhase) FirstPassword(c identity.Command) (kernel.FirstPasswordIntent, error) {
	if !p.matches(c) {
		return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
	}
	if _, err := p.service.repository.firstPasswordMaterial(c, p.intent); err != nil {
		return kernel.FirstPasswordIntent{}, err
	}
	spec, metadata := c.OAuthFirstPasswordFeature()
	_, _, proof, custody := c.OAuthFirstPasswordCustody()
	if !metadata || !custody || proof != p.record.Proof {
		return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
	}
	expected, err := sessionpg.OriginalSessionFields(p.original)
	if err != nil {
		return kernel.FirstPasswordIntent{}, err
	}
	var actual []identity.FeatureField
	var recordFields, originFields int
	digest, err := oauthFirstPasswordRecordDigest(p.record)
	if err != nil {
		return kernel.FirstPasswordIntent{}, err
	}
	for _, field := range spec.Fields {
		if strings.HasPrefix(field.Name, "source-session.") {
			actual = append(actual, field)
		}
		if strings.HasPrefix(field.Name, "oauth-first-password.") {
			switch field.Name {
			case "oauth-first-password.record":
				if !reflect.DeepEqual(field.Value, identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}) {
					return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
				}
				recordFields++
			case "oauth-first-password.origin":
				if !reflect.DeepEqual(field.Value, identity.FeatureValue{Kind: identity.FeatureText, Text: p.origin}) {
					return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
				}
				originFields++
			default:
				return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
			}
		}
	}
	slices.SortFunc(actual, func(a, b identity.FeatureField) int { return strings.Compare(a.Name, b.Name) })
	if !reflect.DeepEqual(expected, actual) || recordFields != 1 || originFields != 1 || p.origin != p.service.c.Origin {
		return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
	}
	return p.intent, nil
}

func (p *oauthFirstPasswordPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if _, err := p.FirstPassword(c); err != nil {
		return err
	}
	if !oauthFirstPasswordPlanShape(plan, p.counters) {
		return password.ErrPasswordWork
	}
	return p.service.c.Counters.ValidateCommandCounters(c, p.counters)
}

// oauthFirstPasswordPlanShape accepts only the OAuth first password plan. It
// carries no OTP attempt: this owner never reserves a challenge, so it is not
// an OTP anonymization consumer.
func oauthFirstPasswordPlanShape(plan kernel.CommandPlan, counters kernel.CommandCounterPlan) bool {
	if plan.Feature == nil || *plan.Feature != kernel.OAuthFirstPasswordRegistration() || plan.SubjectType != "credential" || plan.CommandCounters == nil || *plan.CommandCounters != counters || plan.OTP != nil || plan.Capability != nil || plan.CapabilityIssuance != nil || plan.CaptchaEvidence != nil || plan.RiskEvidence != nil || plan.Delivery != nil || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}) || len(plan.Audits) != 1 {
		return false
	}
	audit := plan.Audits[0]
	return audit.EventType == "identity.password.set" && audit.Required && audit.RequiredRecordCount == 1 && audit.RetentionClass == "protected"
}

func (p *oauthFirstPasswordPhase) prepareHash(ctx context.Context, candidate primitive.Secret) (primitive.EncodedHash, error) {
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

// Only the coordinator's explicit one-use step may ask the OAuth owner to
// consume the proof. A successful callback alone does not permit material writes;
// the kernel separately records completion before invoking ApplyFeature.
func (p *oauthFirstPasswordPhase) ConsumeOAuthFirstPasswordProof(ctx context.Context, w kernel.Work, c identity.Command) error {
	if ctx == nil || !p.matches(c) || p.final != nil || p.service.c.Proofs == nil {
		return password.ErrPasswordWork
	}
	if err := w.RequireOAuthFirstPasswordProofApply(ctx, p, c); err != nil {
		return err
	}
	spec, _ := c.OAuthFirstPasswordFeature()
	if err := p.service.authorize(ctx, p.caller, spec.Binding); err != nil {
		return err
	}
	final, err := p.service.c.Proofs.ConsumeFirstPasswordProof(ctx, w, p, c, p.record, p.csrf, p.origin, p.service.c.MaximumAge)
	if err != nil {
		return err
	}
	if final == nil {
		return password.ErrPasswordWork
	}
	p.final = final
	return nil
}

func (p *oauthFirstPasswordPhase) current(ctx context.Context, w kernel.Work, c identity.Command) error {
	if ctx == nil || !p.matches(c) || p.final == nil {
		return password.ErrPasswordWork
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	spec, _ := c.OAuthFirstPasswordFeature()
	if err := p.service.authorize(ctx, p.caller, spec.Binding); err != nil {
		return err
	}
	if err := mfapg.RequireOAuthFirstPasswordFactors(ctx, w, p, c, p.original); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if p.until.IsZero() || !now.Before(p.until) {
		return identity.ForbiddenError{}
	}
	if _, err := p.original.LifetimeAcross(now); err != nil {
		return identity.ForbiddenError{}
	}
	if oauthFirstPasswordProof(p.record.Proof, spec.Binding.TenantID, spec.Binding.UserID, p.service.c.Session.Profile.Audience, p.service.c.MaximumAge, now) != nil {
		return identity.ForbiddenError{}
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

func (p *oauthFirstPasswordPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.current(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.service.repository.applyFirstPasswordMaterial(ctx, w, p, c, p.intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.current(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.OAuthFirstPasswordRegistration().Operation, AfterVersion: 1}, nil
}

func (p *oauthFirstPasswordPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.current(ctx, w, c); err != nil {
		return err
	}
	if err := p.service.repository.checkFirstPasswordMaterialCommit(ctx, w, p, c, p.intent); err != nil {
		return err
	}
	return p.final(ctx, w, p, c)
}

// Only the original kernel receipt proves this command's terminal outcome.
// A later material read or absent proof row cannot prove original noncommit.
func (*oauthFirstPasswordPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}
