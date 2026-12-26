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

// NewUsernameSigninServiceWithLastLoginMethod is NewSigninService for the
// username/password profile that also records method for each fresh
// username session; the policy must allow it. Consent stays required and no
// HTTP route is added. Construction performs no IO.
func NewUsernameSigninServiceWithLastLoginMethod(pool *database.Pool, c SigninConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	if c.Transport != password.CookieSignin || c.Username == nil || c.Phone != nil {
		return nil, password.ErrPasswordWork
	}
	s, err := NewSigninService(pool, c)
	if err != nil {
		return nil, err
	}
	return withIdentifierLastLoginMethod(s, policy, method)
}

// NewPhoneSigninServiceWithLastLoginMethod is
// NewUsernameSigninServiceWithLastLoginMethod for the verified-phone/password
// profile.
func NewPhoneSigninServiceWithLastLoginMethod(pool *database.Pool, c SigninConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	if c.Transport != password.CookieSignin || c.Phone == nil || c.Username != nil {
		return nil, password.ErrPasswordWork
	}
	s, err := NewSigninService(pool, c)
	if err != nil {
		return nil, err
	}
	return withIdentifierLastLoginMethod(s, policy, method)
}

// NewUsernameMFASigninServiceWithLastLoginMethod is
// NewUsernameMFASigninService whose known-empty sessions record method; a
// committed challenge records nothing, and the factor completion records its
// own method through its separately selected effect.
func NewUsernameMFASigninServiceWithLastLoginMethod(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	if c.Transport != password.CookieSignin {
		return nil, password.ErrPasswordWork
	}
	s, err := NewUsernameMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	return withIdentifierLastLoginMethod(s, policy, method)
}

// NewPhoneMFASigninServiceWithLastLoginMethod is
// NewUsernameMFASigninServiceWithLastLoginMethod for the verified-phone
// profile of NewPhoneMFASigninService.
func NewPhoneMFASigninServiceWithLastLoginMethod(pool *database.Pool, c SigninConfig, m MFAChallengeConfig, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	if c.Transport != password.CookieSignin {
		return nil, password.ErrPasswordWork
	}
	s, err := NewPhoneMFASigninService(pool, c, m)
	if err != nil {
		return nil, err
	}
	return withIdentifierLastLoginMethod(s, policy, method)
}

// withIdentifierLastLoginMethod replaces the composed service's session
// effect with one that records method for its own sign-in operation.
func withIdentifierLastLoginMethod(s *SigninService, policy session.LastLoginMethodPolicy, method session.LoginMethodID) (*SigninService, error) {
	effect, err := sessionpg.NewIdentifierPasswordSigninEffectWithLastLoginMethod(s.c.Session, s.c.Profile, policy, s.operation().OperationID, method)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	s.effect = effect
	return s, nil
}
