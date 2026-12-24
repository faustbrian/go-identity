package oauth

import (
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// SigninMFAChallenge is the outcome of an identity/oauth signin whose
// verified user has enrolled factors: no session, only a continuation to
// complete with one of Methods before ExpiresAt. SigninCommandID names the
// original signin; ContinuationID is the identity.mfa.complete child. Proof
// is that child's bearer, present only on the exact new committed
// invocation; a replay carries Replayed and no Proof. Callback is the
// original allowlisted callback for browser redirects. It never carries a
// provider token or factor details beyond the selectable methods.
type SigninMFAChallenge struct {
	SigninCommandID identity.CommandID
	ContinuationID  identity.CommandID
	Methods         []string
	ExpiresAt       time.Time
	Replayed        bool
	Proof           capability.Proof
	Callback        ValidatedCallbackURL
}

// NewSigninMFAChallenge validates the structural shape only: distinct command
// IDs, at least one supported method, an expiry, the callback and a proof
// exactly when the invocation is not a replay. The native owner must have
// committed the continuation before calling it.
func NewSigninMFAChallenge(c SigninMFAChallenge, proofPresent bool) (SigninMFAChallenge, error) {
	deny := func() (SigninMFAChallenge, error) { return SigninMFAChallenge{}, failure(InvalidInput, nil) }
	if _, err := identity.ParseCommandID(string(c.SigninCommandID)); err != nil {
		return deny()
	}
	if _, err := identity.ParseCommandID(string(c.ContinuationID)); err != nil || c.ContinuationID == c.SigninCommandID {
		return deny()
	}
	if len(c.Methods) == 0 || len(c.Methods) > 4 || c.ExpiresAt.IsZero() || c.Callback.raw == "" || proofPresent == c.Replayed {
		return deny()
	}
	for i, method := range c.Methods {
		if method != "totp" && method != "otp" && method != "recovery-code" && method != "security-key" || slices.Contains(c.Methods[:i], method) {
			return deny()
		}
	}
	c.Methods = slices.Clone(c.Methods)
	return c, nil
}

// Format redacts the continuation bearer and correlated metadata.
func (SigninMFAChallenge) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.SigninMFAChallenge(redacted)"))
}

// MarshalJSON requires explicit transport projection of authorized fields.
func (SigninMFAChallenge) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects implicit credential export.
func (SigninMFAChallenge) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
