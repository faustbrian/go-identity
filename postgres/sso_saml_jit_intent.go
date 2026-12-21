package postgres

import (
	"crypto/sha256"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// SSOSAMLJITIntent identifies one prospective identity in the original
// enterprise SAML callback. The native SSO owner must first establish current
// opt-in policy, trusted signed assertion subject and explicitly verified
// mailbox, verified domain routing and the original evidence deadline. This
// structural metadata establishes none of those proofs and never links by email.
type SSOSAMLJITIntent struct {
	Account                 ProviderAccountAdmission
	Email                   identity.Identifier
	ComparisonProfile       string
	JITPolicyVersion        uint64
	MembershipPolicyVersion uint64
	ValidUntil              time.Time
}

// Format redacts prospective identity and provider correlation.
func (SSOSAMLJITIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOSAMLJITIntent(redacted)"))
}

// MarshalJSON prevents implicit publication of private creation intent.
func (SSOSAMLJITIntent) MarshalJSON() ([]byte, error) { return nil, invalidSSOSAMLJIT() }

// MarshalText denies implicit publication of prospective identity metadata.
func (SSOSAMLJITIntent) MarshalText() ([]byte, error) { return nil, invalidSSOSAMLJIT() }

const ssoSAMLJITIntentField = "sso.saml.jit.identity-intent"

func invalidSSOSAMLJIT() error { return identity.InvalidInputError{Field: "sso_saml_jit"} }

// SSOSAMLJITIntentField binds initial identity, policy and original deadline
// in a detached digest-only field for the native SAML callback command. It
// accepts only the native sso.saml.v1.<64 lowercase hex> namespace and SAML
// account-field profile; OIDC and OAuth2 intent and operation remain distinct.
func SSOSAMLJITIntentField(intent SSOSAMLJITIntent) (identity.FeatureField, error) {
	a := intent.Account
	c := a.Credential
	i := intent.Email
	if a.Account.Version != 1 || a.SocialLinkVersion != 1 || c.Credential.Version != 1 ||
		c.UserAuthorityVersion != 1 || c.IdentifierAuthorityVersion != 1 || c.CredentialAuthorityVersion != 1 ||
		!validSAMLAccountProvider(a.Account.Provider) {
		return identity.FeatureField{}, invalidSSOSAMLJIT()
	}
	if i.Validate(a.Account.UserID) != nil || i.Kind != identity.IdentifierEmail || !i.Verified || i.Primary || i.Version != 1 ||
		intent.JITPolicyVersion == 0 || intent.MembershipPolicyVersion == 0 || !postgresExactTime(intent.ValidUntil) {
		return identity.FeatureField{}, invalidSSOSAMLJIT()
	}
	if _, err := identity.ParseIdentifierID(intent.ComparisonProfile); err != nil {
		return identity.FeatureField{}, invalidSSOSAMLJIT()
	}
	account, err := SSOSAMLSigninAccountFields(a)
	if err != nil {
		return identity.FeatureField{}, invalidSSOSAMLJIT()
	}
	fields := map[string][]byte{
		"domain":                  cborText("golib.sso.saml.jit.identity-intent.v1"),
		"email_id":                cborText(string(i.ID)),
		"email_canonical":         cborText(i.CanonicalValue),
		"email_display":           cborText(i.DisplayValue),
		"normalization_profile":   cborText(i.NormalizationProfile),
		"normalization_version":   cborUint(uint64(i.NormalizationVersion)),
		"comparison_profile":      cborText(intent.ComparisonProfile),
		"jit_policy_version":      cborUint(intent.JITPolicyVersion),
		"membership_policy":       cborUint(intent.MembershipPolicyVersion),
		"original_evidence_until": cborText(intent.ValidUntil.UTC().Format(time.RFC3339Nano)),
	}
	defer func() {
		for _, field := range fields {
			clear(field)
		}
	}()
	for _, field := range account {
		encoded, err := encodeFeatureValue(field.Value)
		if err != nil {
			return identity.FeatureField{}, invalidSSOSAMLJIT()
		}
		fields[field.Name] = encoded
	}
	wire := cborMap(fields)
	defer clear(wire)
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: ssoSAMLJITIntentField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}
