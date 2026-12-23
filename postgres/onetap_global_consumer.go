package postgres

import (
	"context"
	"fmt"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

const oneTapGlobalConsumerID = "identity/oauth/onetap"

// OneTapGlobalConsumerScope selects one original global compromise or logout
// for the identity/oauth/onetap consumer. IDs are locators, not authority.
type OneTapGlobalConsumerScope struct {
	AuthorityID     string
	CascadeID       identity.CascadeID
	SourceCommandID identity.CommandID
}

// OneTapGlobalConsumerAdmission describes the original committed trigger and
// any retained acknowledgement. It does not assert whole-cascade completion.
type OneTapGlobalConsumerAdmission RiskGlobalConsumerAdmission

func (OneTapGlobalConsumerScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OneTapGlobalConsumerScope(redacted)"))
}
func (OneTapGlobalConsumerAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OneTapGlobalConsumerAdmission(redacted)"))
}

var (
	lockOneTapGlobalConsumerSQL       = strings.Replace(lockRiskGlobalConsumerSQL, "m.consumer_id='"+riskGlobalConsumerID+"'", "m.consumer_id='"+oneTapGlobalConsumerID+"'", 1)
	lockOneTapGlobalLogoutConsumerSQL = strings.Replace(lockRiskGlobalLogoutConsumerSQL, "m.consumer_id='"+riskGlobalConsumerID+"'", "m.consumer_id='"+oneTapGlobalConsumerID+"'", 1)
)

// LockOneTapGlobalConsumer locks the original compromise source and the
// identity/oauth/onetap consumer row within the caller's transaction. Only a
// committed compromise with the matching frozen contract is accepted.
func LockOneTapGlobalConsumer(ctx context.Context, tx pgx.Tx, scope OneTapGlobalConsumerScope, contract StatusConsumerContract) (OneTapGlobalConsumerAdmission, error) {
	a, err := lockRiskGlobalConsumer(ctx, tx, RiskGlobalConsumerScope(scope), contract, lockOneTapGlobalConsumerSQL)
	return OneTapGlobalConsumerAdmission(a), err
}

// LockOneTapGlobalLogoutConsumer is LockOneTapGlobalConsumer for the original
// authority.global_logged_out.v1 cascade. A compromise cascade never admits.
func LockOneTapGlobalLogoutConsumer(ctx context.Context, tx pgx.Tx, scope OneTapGlobalConsumerScope, contract StatusConsumerContract) (OneTapGlobalConsumerAdmission, error) {
	a, err := lockRiskGlobalConsumer(ctx, tx, RiskGlobalConsumerScope(scope), contract, lockOneTapGlobalLogoutConsumerSQL)
	return OneTapGlobalConsumerAdmission(a), err
}

// AcknowledgeOneTapGlobalConsumer records the identity/oauth/onetap consumer
// of an original compromise as applied, once, by a proof-only closure: every
// One Tap callback requires the directory authority versions its start was
// admitted under to still be current, so the advance has already ended every
// earlier sign-in and link flow and One Tap binds nothing else to the global
// authority. A replay returns the original acknowledgement. Commit belongs to
// the caller; read back an unknown commit through LockOneTapGlobalConsumer.
func AcknowledgeOneTapGlobalConsumer(ctx context.Context, tx pgx.Tx, scope OneTapGlobalConsumerScope, contract StatusConsumerContract) (OneTapGlobalConsumerAdmission, error) {
	a, err := acknowledgeProofOnlyGlobalConsumer(ctx, tx, RiskGlobalConsumerScope(scope), contract, lockOneTapGlobalConsumerSQL, oneTapGlobalConsumerID)
	return OneTapGlobalConsumerAdmission(a), err
}

// AcknowledgeOneTapGlobalLogoutConsumer is AcknowledgeOneTapGlobalConsumer
// for the original authority.global_logged_out.v1 cascade, under the same
// proof-only closure. A compromise cascade never admits.
func AcknowledgeOneTapGlobalLogoutConsumer(ctx context.Context, tx pgx.Tx, scope OneTapGlobalConsumerScope, contract StatusConsumerContract) (OneTapGlobalConsumerAdmission, error) {
	a, err := acknowledgeProofOnlyGlobalConsumer(ctx, tx, RiskGlobalConsumerScope(scope), contract, lockOneTapGlobalLogoutConsumerSQL, oneTapGlobalConsumerID)
	return OneTapGlobalConsumerAdmission(a), err
}

// OneTapGlobalConsumerMigrationSource widens the acknowledgement shape so
// identity/oauth/onetap can record an applied acknowledgement without a
// writer drain. It must run strictly after both RiskGlobalConsumerMigrationSource
// steps: the first step drops global_consumer_ack_shape_v2 by name and adds a
// NOT VALID superset that keeps the proxy and risk arms unchanged, the second
// validates it. Existing rows remain valid; there is no backfill or downgrade.
type OneTapGlobalConsumerMigrationSource struct{ Version migrations.Version }

func (s OneTapGlobalConsumerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "onetap_global_consumer_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_onetap_global_consumer_expand", migrations.TransactionModeDefault, oneTapGlobalConsumerExpandSQL, "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_onetap_global_consumer_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s'; ALTER TABLE identity.global_authority_consumers VALIDATE CONSTRAINT global_consumer_ack_shape_v3`, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

const oneTapGlobalConsumerExpandSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.global_authority_consumers
 DROP CONSTRAINT global_consumer_ack_shape_v2,
 ADD CONSTRAINT global_consumer_ack_shape_v3 CHECK(
 (state='pending' AND acknowledged_at IS NULL AND (drain_after IS NULL OR (consumer_id='identity/oauth/proxy' AND isfinite(drain_after)))) OR
 (consumer_id='identity/oauth/proxy' AND state='applied' AND drain_after IS NOT NULL AND isfinite(drain_after)
 AND acknowledged_at IS NOT NULL AND isfinite(acknowledged_at) AND acknowledged_at>=drain_after) OR
 (consumer_id='identity/risk' AND state='applied' AND drain_after IS NULL
 AND acknowledged_at IS NOT NULL AND isfinite(acknowledged_at)) OR
 (consumer_id='identity/oauth/onetap' AND state='applied' AND drain_after IS NULL
 AND acknowledged_at IS NOT NULL AND isfinite(acknowledged_at))) NOT VALID;`
