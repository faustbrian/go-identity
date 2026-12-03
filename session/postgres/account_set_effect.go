package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// AccountSetEffectMigrationSource installs the optional command-correlated
// effect evidence after AccountSetMigrationSource, in the same migration
// history. It neither owns retries nor changes existing account sets. Disable
// the feature for rollback; retain acknowledged evidence and migration history.
type AccountSetEffectMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load declares one forward-only transaction with no rewrite or backfill.
func (s AccountSetEffectMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_account_set_effect_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql := strings.ReplaceAll(`SET LOCAL lock_timeout = '5s';
CREATE TABLE @schema@.session_account_set_effects(
 tenant_id @schema@.scope_id NOT NULL,
 command_id @schema@.scope_id NOT NULL,
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 PRIMARY KEY(tenant_id,command_id)
);`, "@schema@", pgx.Identifier{s.Schema}.Sanitize())
	m, err := migrations.NewMigration(s.Version, "identity_session_account_set_effects", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{m}, nil
}

// The coordinator owns the retained result. This narrow participant evidence
// remains independently queryable after later switches and set expiry, so an
// expired claimant can prove the absence of its own effects under journal locks.
func accountSetEffectDigest(b identity.CommandBinding, life kernel.LifecyclePlan) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("identity-session-account-set-effect-v1\x00"))
	var frame [8]byte
	for _, value := range []string{string(b.CommandID), string(b.TenantID), string(b.ActorID), string(b.UserID), b.RecordID, b.OperationID, b.SchemaID, b.PolicyID, b.CorrelationID, life.EventType} {
		binary.BigEndian.PutUint64(frame[:], uint64(len(value)))
		_, _ = h.Write(frame[:])
		_, _ = h.Write([]byte(value))
	}
	for _, value := range []uint64{uint64(b.SchemaVersion), b.PolicyVersion, life.BeforeVersion, life.AfterVersion} {
		binary.BigEndian.PutUint64(frame[:], value)
		_, _ = h.Write(frame[:])
	}
	var digest [32]byte
	h.Sum(digest[:0])
	return digest
}

func recordAccountSetEffect(ctx context.Context, w kernel.Work, schema string, b identity.CommandBinding, life kernel.LifecyclePlan) error {
	digest := accountSetEffectDigest(b, life)
	count, err := w.Exec(ctx, accountSetEffectInsertSQL(schema),
		string(b.TenantID), string(b.CommandID), digest[:])
	return accountSetWriteResult(ctx, count, err)
}

func readAccountSetEffect[R SessionRows](ctx context.Context, q SessionQueryer[R], schema string, b identity.CommandBinding, life kernel.LifecyclePlan) (kernel.RecoveryStatus, error) {
	rows, err := q.Query(ctx, accountSetEffectLookupSQL(schema), string(b.TenantID), string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var got []byte
	if err := rows.Scan(&got); err != nil {
		return kernel.RecoveryUnknown, err
	}
	digest := accountSetEffectDigest(b, life)
	if rows.Next() || rows.Err() != nil || subtle.ConstantTimeCompare(got, digest[:]) != 1 {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
