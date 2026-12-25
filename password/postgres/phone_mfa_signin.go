package passwordpostgres

import (
	password "github.com/faustbrian/go-identity/password"
	database "github.com/faustbrian/go-postgres"
)

// NewPhoneMFASigninService selects verified-phone/password signin followed by
// a confirmed TOTP or security key. Phone must be configured without
// Username; AllowedMethods is empty (TOTP) or holds only "totp" and
// "security-key"; security-key is offered only to an account holding a
// confirmed key. Known-empty factor authority retains ordinary SFA;
// enrolled accounts receive only the original phone-bound non-final challenge.
// Missing, changed or unsupported factors deny without a weaker fallback.
// No final authentication proof or session is issued before factor completion.
// The pool and immutable policy owners are borrowed for bounded concurrent use.
func NewPhoneMFASigninService(pool *database.Pool, c SigninConfig, m MFAChallengeConfig) (*SigninService, error) {
	if c.Phone == nil || c.Username != nil || !independentSigninFactorMethods(m.AllowedMethods) {
		return nil, password.ErrPasswordWork
	}
	return newMFASigninService(pool, c, m)
}
