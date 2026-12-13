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

func (s *magicLinkTOTPService) issuesTrustedDevices() bool {
	if s == nil || s.state == nil {
		return false
	}
	state := s.state()
	return state != nil && state.trustedDevice != nil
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

// MFATrustedDeviceRevocationIndexNamespace owns the two required concurrent
// revocation indexes. Apply its native source after Reference's transactional
// issuance/storage history and before initializing the selected revocation graph.
const MFATrustedDeviceRevocationIndexNamespace = "identity_mfa_trusted_device_revoke_indexes"

func trustedDeviceRevokeStorageSource(base migrations.Source) mfapg.TrustedDeviceRevokeStorageMigrationSource {
	return mfapg.TrustedDeviceRevokeStorageMigrationSource{
		Base: base, Version: 2, ValidationVersion: 3, ActiveIndexVersion: 4, TombstoneIndexVersion: 5,
	}
}

type trustedDeviceRevokeIndexSource struct{}

func (trustedDeviceRevokeIndexSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	history, err := trustedDeviceRevokeStorageSource(mfapg.TrustedDeviceIssueMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return history[len(history)-2:], nil
}

// MFATrustedDeviceRevocationIndexMigrationSource exposes only the selected
// native concurrent indexes. Use the go-migrations runner in
// MFATrustedDeviceRevocationIndexNamespace after applying the transactional
// Reference plan. The source performs no IO and enables no runtime feature.
func (s StoreSet) MFATrustedDeviceRevocationIndexMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.mfaEnrollment == nil || f.mfaEnrollment.revoke == nil {
		return nil, identity.UnavailableError{}
	}
	return trustedDeviceRevokeIndexSource{}, nil
}

func (s StoreSet) requireMFATrustedDeviceRevocationMigrations(ctx context.Context) error {
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: []ModuleID{"identity/mfa/postgres"}})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != MigrationCompatible {
		return identity.UnavailableError{}
	}
	return nil
}

func (s StoreSet) trustedDeviceRevokeMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if s.state.features.mfaEnrollment.revoke == nil {
		return catalog, nil
	}
	for i, h := range catalog {
		if h.namespace != "identity_password_totp_trusted_device" {
			continue
		}
		history, err := trustedDeviceRevokeStorageSource(fixedMigrationSource(h.history)).Load(ctx)
		if err != nil {
			return nil, err
		}
		owners := make(map[migrations.Version]ModuleID, len(h.owners)+2)
		for version, owner := range h.owners {
			owners[version] = owner
		}
		owners[2], owners[3] = "identity/mfa/postgres", "identity/mfa/postgres"
		catalog[i].history = history[:len(history)-2]
		catalog[i].owners = owners
		catalog[i].guards = append(append([]migrationGuard(nil), h.guards...), migrationGuard{
			version: 2, schema: "identity_mfa", tables: []string{"trusted_device_revocation_authorities"},
			columns:     []string{"trusted_devices.revoked_command_id", "trusted_devices.revoked_purpose", "trusted_devices.revoked_at", "trusted_devices.revocation_authority_version"},
			functions:   []string{"trusted_device_identity_immutable_v1"},
			constraints: []string{"trusted_devices.mfa_trusted_device_revocation_attribution", "trusted_devices.mfa_trusted_device_revocation_command"},
		})
		// Command apply only supports transactional batches. Keep both native
		// concurrent stages required for readiness without blocking their own
		// transactional predecessor, as with retained-primary indexes.
		return append(catalog, migrationHistory{
			namespace: MFATrustedDeviceRevocationIndexNamespace, history: history[len(history)-2:],
			nativeOnly: true, nativeAfterReference: true,
			owners: map[migrations.Version]ModuleID{4: "identity/mfa/postgres", 5: "identity/mfa/postgres"},
			guards: []migrationGuard{
				{version: 4, schema: "identity_mfa", tables: []string{"mfa_trusted_device_active_scope"}},
				{version: 5, schema: "identity_mfa", tables: []string{"mfa_trusted_device_revoked_command_scope"}},
			},
		}), nil
	}
	return nil, identity.InvalidInputError{Field: "reference_mfa_trusted_device_issuance_history"}
}
