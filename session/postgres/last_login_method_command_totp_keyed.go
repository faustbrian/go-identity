package postgres

import database "github.com/faustbrian/go-postgres"

// NewPasswordTOTPLastLoginMethodPreferenceCommand selects the original
// password/TOTP preference executor and existing durable request-key custody.
// Current primary cookie, self-policy and named synchronizer proof are required
// before resolving original command history. Protected execution additionally
// fences the current password and confirmed TOTP enrollment/generation in its
// original Work. Other MFA methods remain unselected; no authentication or
// renewed session validity is issued. This mounts no route or callback, borrows
// configured resources and performs no startup I/O. The ordinary command factory
// remains unchanged and continues to reject MFA sources.
func NewPasswordTOTPLastLoginMethodPreferenceCommand(pool *database.Pool, config LastLoginMethodPreferenceCommandConfig) (*LastLoginMethodPreferenceCommand, error) {
	executor, err := NewPasswordTOTPLastLoginMethodPreferenceExecutor(pool, config.Execution)
	if err != nil {
		return nil, err
	}
	return newLastLoginMethodPreferenceCommand(pool, config, executor)
}
