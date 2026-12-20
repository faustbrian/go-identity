package postgres

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

// LegacyAdministrativeRevoker selects only the configured imported USER-key
// profile. It borrows the real primary, its current human/target/configuration
// policy, original coordinator Work and digest-only records. It owns no pool,
// journal or issuance capability; the primary must outlive concurrent calls.
type LegacyAdministrativeRevoker struct{ primary *Service }

var _ apikey.AdministrativeRevoker = (*LegacyAdministrativeRevoker)(nil)

// NewLegacyAdministrativeRevoker explicitly selects the primary's immutable
// verify-only bare SHA-256 profile without IO or bootstrap. Ordinary Service
// administrator revocation remains modern-only. No request chooses a profile,
// supplies a digest, changes ownership or enables legacy issuance.
func NewLegacyAdministrativeRevoker(primary *Service) (*LegacyAdministrativeRevoker, error) {
	if primary == nil || primary.pool == nil || primary.pool.Raw() == nil || primary.config == nil || primary.organizationID != "" {
		return nil, apikey.ErrInvalid
	}
	legacy := primary.config().LegacyConfiguration
	if legacy.Validate() != nil || legacy.Spec().Algorithm != apikey.AlgorithmLegacySHA256V1 || legacy.Spec().State != apikey.ConfigurationVerifyOnly {
		return nil, apikey.ErrInvalid
	}
	return &LegacyAdministrativeRevoker{primary: primary}, nil
}

// RevokeForUser requires the actual current administrator and exact target and
// legacy configuration permissions, even for original receipt-only retries.
// Suspended owners may be revoked. Existing Work atomically persists the
// terminal tombstone, epochs, audit/outbox and original CAS/command receipt.
// Raw secrets, digest custody, historical lineage and other keys stay unchanged.
func (s *LegacyAdministrativeRevoker) RevokeForUser(ctx context.Context, r apikey.AdministrativeRevocation) (identity.CommandResult, error) {
	if s == nil || s.primary == nil || s.primary.config == nil {
		return identity.CommandResult{}, apikey.ErrInvalid
	}
	return s.primary.revokeForUserInConfiguration(ctx, r, s.primary.config().LegacyConfiguration)
}

func (*LegacyAdministrativeRevoker) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey/postgres.LegacyAdministrativeRevoker(redacted)")
}
func (*LegacyAdministrativeRevoker) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (*LegacyAdministrativeRevoker) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }
