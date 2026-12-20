package postgres

import (
	"crypto/sha256"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// OAuthSignupIntent identifies the prospective identity within one OAuth signup
// callback. Account and authority versions must all be initial. The trusted
// native owner binds an original, normalized, provider-verified mailbox, a
// selected policy and the original assertion deadline. Structural validation
// does not establish any of that evidence or authorize creation.
type OAuthSignupIntent struct {
	Account           ProviderAccountAdmission
	Email             identity.Identifier
	ComparisonProfile string
	PolicyVersion     uint64
	ValidUntil        time.Time
}

// Format redacts the provider subject, mailbox and linked identity details.
func (OAuthSignupIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthSignupIntent(redacted)"))
}

// MarshalJSON prevents accidental publication of private creation intent.
func (OAuthSignupIntent) MarshalJSON() ([]byte, error) { return nil, invalidOAuthSignup() }

const oauthSignupIntentField = "oauth.signup.identity-intent"

func invalidOAuthSignup() error { return identity.InvalidInputError{Field: "oauth_signup"} }

// OAuthSignupIntentField returns a detached digest-only field for the original
// callback's prepared command. All prospective identity values are covered
// without adding a plaintext email field to the callback's outcome.
func OAuthSignupIntentField(intent OAuthSignupIntent) (identity.FeatureField, error) {
	a := intent.Account
	c := a.Credential
	i := intent.Email
	if a.Account.Version != 1 || a.SocialLinkVersion != 1 || c.Credential.Version != 1 ||
		c.UserAuthorityVersion != 1 || c.IdentifierAuthorityVersion != 1 || c.CredentialAuthorityVersion != 1 {
		return identity.FeatureField{}, invalidOAuthSignup()
	}
	if i.Validate(a.Account.UserID) != nil || i.Kind != identity.IdentifierEmail || !i.Verified || i.Primary || i.Version != 1 || i.NormalizationProfile == "" || i.NormalizationVersion == 0 ||
		intent.PolicyVersion == 0 || !postgresExactTime(intent.ValidUntil) {
		return identity.FeatureField{}, invalidOAuthSignup()
	}
	if _, err := identity.ParseIdentifierID(intent.ComparisonProfile); err != nil {
		return identity.FeatureField{}, invalidOAuthSignup()
	}
	account, err := OAuthSigninAccountFields(a)
	if err != nil {
		return identity.FeatureField{}, invalidOAuthSignup()
	}
	fields := map[string][]byte{
		"domain":                  cborText("golib.oauth.signup.identity-intent.v1"),
		"email_id":                cborText(string(i.ID)),
		"email_canonical":         cborText(i.CanonicalValue),
		"email_display":           cborText(i.DisplayValue),
		"normalization_profile":   cborText(i.NormalizationProfile),
		"normalization_version":   cborUint(uint64(i.NormalizationVersion)),
		"comparison_profile":      cborText(intent.ComparisonProfile),
		"signup_policy_version":   cborUint(intent.PolicyVersion),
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
			return identity.FeatureField{}, invalidOAuthSignup()
		}
		fields[field.Name] = encoded
	}
	wire := cborMap(fields)
	defer clear(wire)
	digest := sha256.Sum256(wire)
	return identity.FeatureField{Name: oauthSignupIntentField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}, nil
}
