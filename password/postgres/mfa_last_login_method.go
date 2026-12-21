package passwordpostgres

import (
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// NewMFASigninServiceWithLastLoginMethod selects the existing durable password
// observation only for successful ordinary fallback on the original MFA-aware
// email/password cookie service. A committed partial-auth challenge never runs
// the final-session effect or records password success. Final factor completion
// requires its separately selected session effect and the same privacy policy.
// Original password, factor, risk, policy, transaction and delivery custody are
// unchanged. This constructor performs no I/O and grants no user consent.
func NewMFASigninServiceWithLastLoginMethod(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, policy session.LastLoginMethodPolicy) (*SigninService, error) {
	if c.Transport != password.CookieSignin || c.Username != nil || c.Phone != nil || !policy.Allows("password") {
		return nil, password.ErrPasswordWork
	}
	s, err := NewMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	effect, err := sessionpg.NewPasswordSigninEffectWithLastLoginMethod(c.Session, c.Profile, policy)
	if err != nil {
		return nil, err
	}
	s.effect = effect
	return s, nil
}
