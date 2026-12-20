package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// CredentialForcedChangeMigrationSource expands the existing user credential
// authority with the exact pending password anchor. Install it after credential
// authority history and before selecting forced administrative replacement.
// Constant zero/empty defaults keep legacy users ordinary without a backfill.
// The NOT VALID check constrains new writes without scanning installed users;
// validation may be scheduled separately. No legacy migration is rewritten.
//
// Deploy all ordinary credential/session readers with the user-wide fence before
// enabling forced writes. Reverting those readers while pending markers exist
// would remove admission enforcement; reverting this schema would discard state.
// Base and Version are deployment composition, not request-selected values.
type CredentialForcedChangeMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

func (s CredentialForcedChangeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilStatusSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, invalidCredentialReplacement()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, invalidCredentialReplacement()
	}
	for _, old := range history {
		if old.Version() >= s.Version {
			return nil, invalidCredentialReplacement()
		}
	}
	step, err := migrations.NewMigration(s.Version, "identity_credential_forced_change", migrations.TransactionModeDefault, credentialForcedChangeSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return append(append([]migrations.Migration(nil), history...), step), nil
}

const credentialForcedChangeSQL = `SET LOCAL lock_timeout='1s';
ALTER TABLE identity.users
 ADD COLUMN forced_change_generation numeric NOT NULL DEFAULT 0,
 ADD COLUMN forced_change_credential_id text COLLATE "C" NOT NULL DEFAULT '',
 ADD CONSTRAINT identity_users_forced_change_anchor CHECK (
   scale(forced_change_generation)=0
   AND forced_change_generation BETWEEN 0 AND 18446744073709551615
   AND ((forced_change_generation=0 AND forced_change_credential_id='')
     OR (forced_change_generation>0 AND octet_length(forced_change_credential_id) BETWEEN 1 AND 128
       AND forced_change_credential_id !~ '[[:cntrl:] ]'))
 ) NOT VALID;
`
