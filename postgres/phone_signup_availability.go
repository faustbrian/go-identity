package postgres

import (
	"context"
	"crypto/hmac"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// PhoneSignupNumberIntent is the trusted native phone owner's original signup
// projection, not possession, availability or account-creation authority. Before
// supplying it, that owner authenticates the original identifier-bound pre-auth
// transaction and recomputes NumberIdentifierBinding through phone's signup
// binding function. OriginalIdentifierBinding is the original transaction's
// retained commitment. Never populate either commitment from browser input.
// The kernel does not normalize a number or import the phone/session owners.
// Keep this projection invocation-local; do not retain it as reusable proof.
type PhoneSignupNumberIntent struct {
	TenantID                  identity.TenantID
	AnonymousFlowID           identity.PreAuthTransactionID
	CanonicalNumber           string
	NormalizationProfile      string
	NormalizationVersion      uint32
	OriginalIdentifierBinding [32]byte
	NumberIdentifierBinding   [32]byte
}

func (PhoneSignupNumberIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.PhoneSignupNumberIntent(redacted)"))
}

func (PhoneSignupNumberIntent) MarshalJSON() ([]byte, error) { return nil, invalidPhoneSignupNumber() }
func (PhoneSignupNumberIntent) MarshalText() ([]byte, error) { return nil, invalidPhoneSignupNumber() }

func invalidPhoneSignupNumber() error {
	return identity.InvalidInputError{Field: "phone_signup_number"}
}

// AdmitPhoneSignupNumber privately classifies the original canonical signup
// number during the exact native owner's preparation invocation. False with no
// error means no signup delivery; it discloses no occupant, status or identity.
// All occupants block, including pending, inactive and unknown-profile records.
// Live retirement blocks under the enlisted directory's retained reuse policy.
// Missing keys and infrastructure errors deny rather than imply availability.
//
// The trusted owner must authenticate the original pre-auth and recompute the
// phone-owned commitment before constructing intent. This method checks their
// exact scope and consistency, not possession or metadata validity. It creates
// no account, pending identifier, OTP, delivery, reusable proof or future ID.
// Preparation releases its tenant fence before generation: the owner must call
// SelectPhoneSignupNumber again in Apply and its final CheckFeatureCommit.
// Borrow Work serially and retain neither Work nor intent after the callback.
func (w Work) AdmitPhoneSignupNumber(ctx context.Context, owner FeaturePreparationContributor, command identity.Command, intent PhoneSignupNumberIntent, domain *PhoneEnrollmentDomain) (bool, error) {
	if err := w.usable(); err != nil {
		return false, err
	}
	if w.state.featureApplying || w.state.featureCommitting || w.state.featurePreparationCommand == nil ||
		*w.state.featurePreparationCommand != command || w.state.featurePreparationPlan == nil {
		return false, w.fail(w.state.ctx, invalidWork())
	}
	return w.phoneSignupNumberAvailable(ctx, owner, command, intent, domain, w.state.featurePreparationPlan)
}

// SelectPhoneSignupNumber repeats original signup-number admission inside the
// exact native owner's ApplyFeature or final CheckFeatureCommit transaction.
// Only the selected anonymous signup schema is admitted; ordinary enrollment
// and signin cannot borrow it. The original command, tenant, flow, commitments,
// number policy and enlisted kernel repository must remain unchanged.
//
// Canonical occupancy or live retirement returns false without poisoning Work,
// permitting the owning native workflow's neutral no-delivery outcome. A false
// final check must roll back any provisional issuance/delivery; it is not an
// instruction to retain them. Invalid input, unavailable keys and SQL failures
// poison usable Work. A true result authorizes no account creation or session;
// the later verification/creation transition must independently recheck reuse.
// The coordinator retains the existing tenant fence until this Work closes.
// Use serially and retain no Work, intent or availability result as authority.
func (w Work) SelectPhoneSignupNumber(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, intent PhoneSignupNumberIntent, domain *PhoneEnrollmentDomain) (bool, error) {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return false, err
	}
	if w.state.execution == nil || w.state.execution.reservation == nil {
		return false, w.fail(w.state.ctx, invalidWork())
	}
	plan := w.state.execution.reservation.plan
	available, err := w.phoneSignupNumberAvailable(ctx, owner, command, intent, domain, plan)
	if err != nil {
		return false, err
	}
	if err := w.recordPhoneSignupNumberSelection(ctx, plan, available); err != nil {
		return false, err
	}
	return available, nil
}

func (w Work) phoneSignupNumberAvailable(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, intent PhoneSignupNumberIntent, domain *PhoneEnrollmentDomain, plan *admittedKernelPlan) (bool, error) {
	fail := func(err error) (bool, error) { return false, w.fail(w.state.ctx, err) }
	if ctx == nil || owner == nil || domain == nil || domain.repository == nil || !domain.reuse.valid() {
		return fail(invalidPhoneSignupNumber())
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	binding, feature, _, err := w.FeatureScope(owner)
	if err != nil {
		return fail(invalidWork())
	}
	expected := PhoneSignupSendRegistration()
	spec, selected := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	_, session := command.SessionToken()
	if !selected || !cookie || code || recovery || session || feature != expected || spec.Operation != expected.Operation || spec.Binding != binding ||
		binding.ValidateFor(expected.Operation) != nil || binding.RecordID != string(binding.CommandID) ||
		binding.ActorKind != authorization.SubjectServiceAccount || binding.UserID != "" || binding.AnonymousFlowID == "" {
		return fail(invalidPhoneSignupNumber())
	}
	if intent.TenantID != binding.TenantID || string(intent.AnonymousFlowID) != binding.AnonymousFlowID ||
		intent.OriginalIdentifierBinding == ([32]byte{}) || !hmac.Equal(intent.OriginalIdentifierBinding[:], intent.NumberIdentifierBinding[:]) ||
		intent.NormalizationProfile != domain.profile || intent.NormalizationVersion != domain.version ||
		intent.NormalizationProfile == "" || intent.NormalizationVersion == 0 || !phoneEnrollmentNumberShape(intent.CanonicalNumber) {
		return fail(invalidPhoneSignupNumber())
	}
	if plan == nil || plan.binding != binding || plan.feature == nil || *plan.feature != feature {
		return fail(invalidWork())
	}
	enlisted := false
	for _, entry := range plan.contributors {
		if entry.descriptor.Owner == "identity/postgres" && entry.contributor == domain.repository {
			enlisted = true
		}
	}
	if !enlisted {
		return fail(invalidWork())
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return false, err
	}
	// Replace's canonical classifier checks every occupant and retirement without
	// reserving new IDs. Empty IDs exclude no stored occupant; no replacement runs.
	blocked, err := classifyIdentifierReuse(ctx, w, identity.IdentifierChange{Action: identity.IdentifierReplace,
		TenantID: binding.TenantID, Kind: identity.IdentifierPhone, CanonicalValue: intent.CanonicalNumber}, domain.reuse, now, true)
	if err != nil {
		return false, err
	}
	return !blocked, nil
}
