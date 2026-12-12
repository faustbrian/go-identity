package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PasswordTOTPTrustedDeviceConfiguration selects the original credential
// issuance for explicitly requested password and TOTP completion. The lookup
// key must be independent from session, capability and factor material. The
// same configuration never enables device-based login or step-up.
type PasswordTOTPTrustedDeviceConfiguration struct {
	Deployment  string
	LookupKey   session.TrustedDeviceLookupKey
	Lifetime    time.Duration
	RotateAfter time.Duration
}

type passwordTOTPTrustedDevice struct {
	issuer   *mfapg.TrustedDeviceTOTPCompletionIssuer
	lifetime time.Duration
}

func newPasswordTOTPTrustedDevice(c PasswordTOTPTrustedDeviceConfiguration, schema string, maximum time.Duration) (*passwordTOTPTrustedDevice, error) {
	invalid := identity.InvalidInputError{Field: "reference_password_totp_trusted_device"}
	if c.Lifetime%time.Microsecond != 0 {
		return nil, invalid
	}
	policy, err := mfa.NewTrustedDevicePolicy(c.Lifetime, c.RotateAfter)
	if err != nil {
		return nil, invalid
	}
	issuer, err := mfapg.NewTrustedDeviceTOTPCompletionIssuer(mfapg.TrustedDeviceIssueConfig{
		Deployment: c.Deployment, SessionSchema: schema, Policy: policy, LookupKey: c.LookupKey, MaximumDuration: maximum,
	})
	if err != nil {
		return nil, invalid
	}
	return &passwordTOTPTrustedDevice{issuer: issuer, lifetime: c.Lifetime}, nil
}

// The session owner already persisted and canonically checked the replacement
// session in this Work, immediately before this effect. A rollback discards the
// device row as well. The original secret is never part of durable preparation.
func (p *magicTOTPPhase) stageTrustedDevice(ctx context.Context, w kernel.Work, command identity.Command, locked mfapg.LockedTOTPCompletion) error {
	selected := p.state.trustedDevice
	if selected == nil || p.input.passwordPrimary == nil {
		return identity.ForbiddenError{}
	}
	record, err := p.sessionRecord(command)
	if err != nil {
		return err
	}
	spec, err := record.Bindings()
	if err != nil {
		return err
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return identity.UnavailableError{}
	}
	token, err := session.NewToken(32)
	if err != nil {
		return identity.UnavailableError{}
	}
	p.deviceReceipt, err = selected.issuer.Issue(ctx, w, p, command, locked, mfapg.TrustedDeviceIssueInput{
		TrustDevice: true, ID: mfa.TrustedDeviceID(id), Token: token, Session: record, ExpiresAt: spec.IssuedAt.Add(selected.lifetime),
	})
	return err
}

func passwordTOTPTrustedDeviceMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	steps, err := (mfapg.TrustedDeviceIssueMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{
		namespace: "identity_password_totp_trusted_device", history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/mfa/postgres"},
		guards: []migrationGuard{{version: 1, schema: "identity_mfa", tables: []string{"trusted_devices"}}},
	}), nil
}
