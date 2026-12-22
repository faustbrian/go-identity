package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// AnonymousSigninCaptchaConfiguration selects a bounded CAPTCHA verifier and
// durable evidence storage for guest signin. Leave Replay.Policy, Issuer.Replay
// and Issuer.Executor unset for native ownership. Co-selected password signup
// CAPTCHA must share the replay scope and retained evidence storage.
type AnonymousSigninCaptchaConfiguration PasswordSignupCaptchaConfiguration

func (AnonymousSigninCaptchaConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.AnonymousSigninCaptchaConfiguration(redacted)")
}

func (AnonymousSigninCaptchaConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (AnonymousSigninCaptchaConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// ComposeStoresWithAnonymousSigninCaptcha requires CAPTCHA for native guest
// signin. HTTPAnonymous.Signin remains a separate opt-in. Guest read, deletion,
// upgrade and metadata-only recovery use their existing owners. Construction
// performs no I/O; apply the selected migrations before serving.
func ComposeStoresWithAnonymousSigninCaptcha(c StoreConfiguration, d ReferenceDependencies, captcha AnonymousSigninCaptchaConfiguration) (StoreSet, error) {
	if c.Anonymous == nil || c.OTP == nil || c.Delivery == nil {
		return StoreSet{}, invalidAnonymousSigninCaptcha()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{anonymousSigninCaptcha: &captcha})
}

func selectAnonymousSigninCaptchaRisk(c StoreConfiguration, original risk.Policy) (StoreConfiguration, error) {
	base := c.Velocity.Native.Policy
	if c.DurableAdmission != nil {
		base = c.DurableAdmission.Policy
	}
	selected, err := base.WithAnonymousSigninCaptcha()
	if err != nil {
		return StoreConfiguration{}, invalidAnonymousSigninCaptcha()
	}
	if c.DurableAdmission != nil {
		durable := *c.DurableAdmission
		durable.Policy = selected
		c.DurableAdmission = &durable
	} else {
		c.Velocity.Native.Policy = selected
	}
	if deletion := c.Anonymous.Deletion; deletion != nil {
		// Only carry policy custody already shared by the graph. The original
		// composeAnonymous guard still rejects independently supplied policies.
		if counters := deletion.Risk.CommandCounters; counters != nil && counters.Policy == original && selected != original {
			guestCopy, deletionCopy, countersCopy := *c.Anonymous, *deletion, *counters
			countersCopy.Policy = selected
			deletionCopy.Risk.CommandCounters = &countersCopy
			guestCopy.Deletion = &deletionCopy
			c.Anonymous = &guestCopy
		}
	}
	return c, nil
}

func (c AnonymousSigninCaptchaConfiguration) compose(policy risk.Policy, signup *PasswordSignupCaptchaConfiguration) (*anonymouspg.SigninCaptchaConfig, error) {
	selection, err := policy.Admit("identity.anonymous.signin")
	if err != nil || c.ManagedSite != nil {
		return nil, invalidAnonymousSigninCaptcha()
	}
	issuer, custody, err := bindReferenceResetCaptcha(c.Replay, c.Issuer, policy)
	if err != nil || signup != nil && !PasswordResetCaptchaConfiguration(c).sharesStorageWith(*signup, policy, custody, selection.PolicyVersion) {
		return nil, invalidAnonymousSigninCaptcha()
	}
	repository, err := riskpg.NewRepository(riskpg.Config{Schema: c.Schema, PolicyVersion: selection.PolicyVersion, EvidenceKeys: issuer.Keys,
		EnvelopeKeys: c.EnvelopeKeys, CurrentEnvelopeKey: c.CurrentEnvelopeKey,
		CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true})
	if err != nil {
		return nil, invalidAnonymousSigninCaptcha()
	}
	return &anonymouspg.SigninCaptchaConfig{ConfigurationID: c.ConfigurationID, Repository: repository, Issuer: issuer}, nil
}

func invalidAnonymousSigninCaptcha() error {
	return identity.InvalidInputError{Field: "reference_anonymous_signin_captcha"}
}
