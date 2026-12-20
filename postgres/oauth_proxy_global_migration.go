package postgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OAuthProxyGlobalConsumerMigrationSource expands the existing global consumer
// row with an exact terminal acknowledgement. Install this two-step suffix in
// an earlier rollout than selecting the proxy consumer. Existing pending rows
// and old global-advance writers remain valid; there is no data backfill.
type OAuthProxyGlobalConsumerMigrationSource struct{ Version migrations.Version }

func (s OAuthProxyGlobalConsumerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_global_consumer_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_oauth_proxy_global_consumer_expand", migrations.TransactionModeDefault, oauthProxyGlobalConsumerExpandSQL, "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_oauth_proxy_global_consumer_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s'; ALTER TABLE identity.global_authority_consumers VALIDATE CONSTRAINT global_consumer_ack_shape`, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

// Only metadata changes acquire the brief exclusive lock. Validation is a
// separate migration and never retains that exclusive lock across its scan.
const oauthProxyGlobalConsumerExpandSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.global_authority_consumers
 ADD COLUMN acknowledged_at timestamptz,
 ADD COLUMN drain_after timestamptz,
 DROP CONSTRAINT global_authority_consumers_state_check,
 ADD CONSTRAINT global_consumer_ack_shape CHECK(
 (state='pending' AND acknowledged_at IS NULL AND (drain_after IS NULL OR (consumer_id='identity/oauth/proxy' AND isfinite(drain_after)))) OR
 (consumer_id='identity/oauth/proxy' AND state='applied' AND drain_after IS NOT NULL AND isfinite(drain_after)
 AND acknowledged_at IS NOT NULL AND isfinite(acknowledged_at) AND acknowledged_at>=drain_after)) NOT VALID;`
