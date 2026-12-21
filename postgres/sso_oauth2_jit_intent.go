package postgres

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// SSOOAuth2JITIntent identifies one prospective identity in the original
// enterprise OAuth2 callback. The native SSO owner must first establish current
// opt-in policy, trusted identity-endpoint subject and explicitly verified
// mailbox, verified domain routing and the original evidence deadline. This
// structural metadata establishes none of those proofs and never links by email.
type SSOOAuth2JITIntent struct {
	Account                 ProviderAccountAdmission
	Email                   identity.Identifier
	ComparisonProfile       string
	JITPolicyVersion        uint64
	MembershipPolicyVersion uint64
	ValidUntil              time.Time
}

// Format redacts prospective identity and provider correlation.
func (SSOOAuth2JITIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.SSOOAuth2JITIntent(redacted)"))
}

// MarshalJSON prevents implicit publication of private creation intent.
func (SSOOAuth2JITIntent) MarshalJSON() ([]byte, error) { return nil, invalidSSOOAuth2JIT() }

const ssoOAuth2JITIntentField = "sso.oauth2.jit.identity-intent"

func invalidSSOOAuth2JIT() error { return identity.InvalidInputError{Field: "sso_oauth2_jit"} }

// SSOOAuth2JITIntentField binds initial identity, policy and original deadline
// in a detached digest-only field for the native OAuth2 callback command. It
// accepts only the native sso.oauth2.v1.<64 lowercase hex> namespace and OAuth2
// account-field profile; OIDC and SAML intent and operation remain distinct.
func SSOOAuth2JITIntentField(intent SSOOAuth2JITIntent) (identity.FeatureField, error) {
	a := intent.Account
	c := a.Credential
	i := intent.Email
	if a.Account.Version != 1 || a.SocialLinkVersion != 1 || c.Credential.Version != 1 ||
		c.UserAuthorityVersion != 1 || c.IdentifierAuthorityVersion != 1 || c.CredentialAuthorityVersion != 1 ||
		!validSSOOAuth2JITProviderNamespace(a.Account.Provider) {
		return identity.FeatureField{}, invalidSSOOAuth2JIT()
	}
	if i.Validate(a.Account.UserID) != nil || i.Kind != identity.IdentifierEmail || !i.Verified || i.Primary || i.Version != 1 ||
		intent.JITPolicyVersion == 0 || intent.MembershipPolicyVersion == 0 || !postgresExactTime(intent.ValidUntil) {
		return identity.FeatureField{}, invalidSSOOAuth2JIT()
	}
	if _, err := identity.ParseIdentifierID(intent.ComparisonProfile); err != nil {
		return identity.FeatureField{}, invalidSSOOAuth2JIT()
	}
	account, err := SSOOAuth2SigninAccountFields(a)
	if err != nil {
		return identity.FeatureField{}, invalidSSOOAuth2JIT()
	}
	fields := map[string][]byte{
		"domain":                  cborText("golib.sso.oauth2.jit.identity-intent.v1"),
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
			return identity.FeatureField{}, invalidSSOOAuth2JIT()
		}
		fields[field.Name] = encoded
	}
	wire := cborMap(fields)
	defer clear(wire)
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: ssoOAuth2JITIntentField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}

func validSSOOAuth2JITProviderNamespace(provider string) bool {
	digest, ok := strings.CutPrefix(provider, "sso.oauth2.v1.")
	if !ok || len(digest) != 64 {
		return false
	}
	for _, c := range []byte(digest) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
