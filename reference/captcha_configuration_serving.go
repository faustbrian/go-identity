package reference

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// managedCaptchaServing binds a served verifier to the managed site row, so
// native issuance and use admit it only while the committed site revision
// names exactly this verifier. Verifiers A and B select the original 1 to 2
// pair and C the 2 to 3 successor. A process keeps one verifier: after a
// committed change the old verifier is refused until a recomposition serves
// the new one. The site schema must be the served evidence schema.
func managedCaptchaServing(m ManagedCaptchaConfiguration, schema string, served risk.CaptchaEvidenceCustody) (*riskpg.CaptchaSiteConfigurationChange, error) {
	invalid := identity.InvalidInputError{Field: "reference_captcha_managed_site"}
	if schema == "" || m.Site.Schema != schema {
		return nil, invalid
	}
	initial, successor, err := managedCaptchaConfigurationOwners(m)
	if err != nil {
		return nil, invalid
	}
	switch {
	case m.Next.ValidateIssuerCustody(served) == nil:
		return successor, nil
	case m.Initial.ValidateIssuerCustody(served) == nil, m.Current.ValidateIssuerCustody(served) == nil:
		return initial, nil
	}
	return nil, invalid
}

// managedSiteMatches reports whether a profile on the signup evidence schema
// follows the managed site exactly when signup does. Without a signup profile
// there is nothing to share. A one-sided selection would let one route bypass
// the committed verifier revision on the same evidence.
func managedSiteMatches(signup *PasswordSignupCaptchaConfiguration, profile PasswordSignupCaptchaConfiguration) bool {
	return signup == nil || (signup.ManagedSite == nil) == (profile.ManagedSite == nil)
}
