package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

const riskGlobalConsumerID = "identity/risk"

// RiskGlobalConsumerScope selects one original global compromise for the
// identity/risk consumer. IDs are locators, not authority; the configured
// worker owns its primary pool and the exact frozen contract.
type RiskGlobalConsumerScope struct {
	AuthorityID     string
	CascadeID       identity.CascadeID
	SourceCommandID identity.CommandID
}

// RiskGlobalConsumerAdmission describes the original committed trigger and
// any retained acknowledgement. It does not assert whole-cascade completion.
type RiskGlobalConsumerAdmission struct {
	Scope                       RiskGlobalConsumerScope
	BeforeVersion, AfterVersion uint64
	RequestedAt, AcknowledgedAt time.Time
}

func (RiskGlobalConsumerScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.RiskGlobalConsumerScope(redacted)"))
}
func (RiskGlobalConsumerAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.RiskGlobalConsumerAdmission(redacted)"))
}

// LockRiskGlobalConsumer locks the original source and the identity/risk
// consumer row within the caller's transaction. Only a committed compromise
// with the matching frozen contract is accepted; a later global advance does
// not replace this source.
func LockRiskGlobalConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract) (RiskGlobalConsumerAdmission, error) {
	return lockRiskGlobalConsumer(ctx, tx, scope, contract, lockRiskGlobalConsumerSQL)
}

// LockRiskGlobalLogoutConsumer is LockRiskGlobalConsumer for the original
// authority.global_logged_out.v1 cascade. A compromise cascade never admits.
func LockRiskGlobalLogoutConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract) (RiskGlobalConsumerAdmission, error) {
	return lockRiskGlobalConsumer(ctx, tx, scope, contract, lockRiskGlobalLogoutConsumerSQL)
}

func lockRiskGlobalConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract, query string) (RiskGlobalConsumerAdmission, error) {
	var zero RiskGlobalConsumerAdmission
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	_, commandErr := identity.ParseCommandID(string(scope.SourceCommandID))
	if ctx == nil || nilQueryDependency(tx) || !queryScopeText(scope.AuthorityID) || cascadeErr != nil || commandErr != nil || contract.Version == 0 || contract.Fingerprint == ([32]byte{}) {
		return zero, identity.InvalidInputError{Field: "risk_global_consumer"}
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(scope.SourceCommandID))
	var before, after, state, event string
	var version uint32
	var fingerprint []byte
	var requested time.Time
	var acknowledged *time.Time
	err := tx.QueryRow(ctx, query, scope.AuthorityID, string(scope.CascadeID), command).Scan(&before, &after, &requested, &event, &version, &fingerprint, &state, &acknowledged)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, identity.ForbiddenError{}
	}
	if err != nil {
		return zero, readFailure(ctx, err)
	}
	prior, e1 := strconv.ParseUint(before, 10, 64)
	next, e2 := strconv.ParseUint(after, 10, 64)
	if e1 != nil || e2 != nil || prior == 0 || next <= prior || next-prior != 1 ||
		version != contract.Version || !bytes.Equal(fingerprint, contract.Fingerprint[:]) ||
		event != lifecycleEventID(scope.SourceCommandID, 0) || requested.IsZero() ||
		(state == "pending") != (acknowledged == nil) || state != "pending" && state != "applied" {
		return zero, identity.ForbiddenError{}
	}
	out := RiskGlobalConsumerAdmission{Scope: scope, BeforeVersion: prior, AfterVersion: next, RequestedAt: requested.UTC()}
	if acknowledged != nil {
		out.AcknowledgedAt = acknowledged.UTC()
	}
	return out, nil
}

// AcknowledgeRiskGlobalConsumer is the identity/risk consumer's terminal hook.
// The caller must already have proved, in this transaction, that no risk
// artifact binds the global authority and that the risk/valkey subordinate
// checkpoint for this cascade is healthy. It re-locks the original admission
// and records only this consumer as applied, once; a replay returns the
// original acknowledgement. Commit belongs to the caller; read back an
// unknown commit through LockRiskGlobalConsumer.
func AcknowledgeRiskGlobalConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract) (RiskGlobalConsumerAdmission, error) {
	return acknowledgeRiskGlobalConsumer(ctx, tx, scope, contract, lockRiskGlobalConsumerSQL)
}

// AcknowledgeRiskGlobalLogoutConsumer is AcknowledgeRiskGlobalConsumer for the
// original authority.global_logged_out.v1 cascade, under the same proof-only
// closure: identity/risk binds no global authority, so logout changes nothing
// it owns. A compromise cascade never admits.
func AcknowledgeRiskGlobalLogoutConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract) (RiskGlobalConsumerAdmission, error) {
	return acknowledgeRiskGlobalConsumer(ctx, tx, scope, contract, lockRiskGlobalLogoutConsumerSQL)
}

func acknowledgeRiskGlobalConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract, query string) (RiskGlobalConsumerAdmission, error) {
	return acknowledgeProofOnlyGlobalConsumer(ctx, tx, scope, contract, query, riskGlobalConsumerID)
}

// acknowledgeProofOnlyGlobalConsumer records one consumer, whose lock query
// selects exactly that consumer, as applied without a writer drain, once.
func acknowledgeProofOnlyGlobalConsumer(ctx context.Context, tx pgx.Tx, scope RiskGlobalConsumerScope, contract StatusConsumerContract, query, consumer string) (RiskGlobalConsumerAdmission, error) {
	admission, err := lockRiskGlobalConsumer(ctx, tx, scope, contract, query)
	if err != nil || !admission.AcknowledgedAt.IsZero() {
		return admission, err
	}
	err = tx.QueryRow(ctx, `UPDATE identity.global_authority_consumers SET state='applied',acknowledged_at=clock_timestamp()
 WHERE cascade_id=$1 AND consumer_id=$2 AND state='pending' AND drain_after IS NULL RETURNING acknowledged_at`, string(scope.CascadeID), consumer).Scan(&admission.AcknowledgedAt)
	if err != nil || ctx.Err() != nil {
		return RiskGlobalConsumerAdmission{}, readFailure(ctx, err)
	}
	admission.AcknowledgedAt = admission.AcknowledgedAt.UTC()
	return admission, nil
}

const lockRiskGlobalConsumerSQL = `SELECT c.before_version::text,c.after_version::text,c.requested_at,c.event_id,
 m.contract_version,m.contract_fingerprint,m.state,m.acknowledged_at
 FROM identity.global_authority_cascades c
 JOIN identity.global_authority_consumers m USING(cascade_id)
 JOIN identity.global_authorities g ON g.authority_id=c.authority_id
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.partition_id,c.operation,c.command_key)
 WHERE c.authority_id=$1 AND c.cascade_id=$2 AND c.command_key=$3 AND c.generation=1
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.event_type='authority.global_compromised.v1'
 AND c.state='pending' AND g.version>=c.after_version AND j.state='committed'
 AND m.consumer_id='identity/risk' FOR UPDATE OF m FOR SHARE OF g`

const lockRiskGlobalLogoutConsumerSQL = `SELECT c.before_version::text,c.after_version::text,c.requested_at,c.event_id,
 m.contract_version,m.contract_fingerprint,m.state,m.acknowledged_at
 FROM identity.global_authority_cascades c
 JOIN identity.global_authority_consumers m USING(cascade_id)
 JOIN identity.global_authorities g ON g.authority_id=c.authority_id
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.partition_id,c.operation,c.command_key)
 WHERE c.authority_id=$1 AND c.cascade_id=$2 AND c.command_key=$3 AND c.generation=1
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.event_type='authority.global_logged_out.v1'
 AND c.state='pending' AND g.version>=c.after_version AND j.state='committed'
 AND m.consumer_id='identity/risk' FOR UPDATE OF m FOR SHARE OF g`

// RiskGlobalConsumerMigrationSource widens the global consumer acknowledgement
// shape so identity/risk can record an applied acknowledgement without a
// writer drain. It extends the columns and constraint of
// OAuthProxyGlobalConsumerMigrationSource and must run strictly after both of
// that source's steps, including its validation, even when the two live in
// different ledgers: the first step here drops the proxy constraint by name
// and replaces it with a NOT VALID superset, the second validates it. Existing
// rows remain valid; there is no backfill or down migration.
type RiskGlobalConsumerMigrationSource struct{ Version migrations.Version }

func (s RiskGlobalConsumerMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "risk_global_consumer_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "identity_risk_global_consumer_expand", migrations.TransactionModeDefault, riskGlobalConsumerExpandSQL, "")
	if err != nil {
		return nil, err
	}
	validate, err := migrations.NewMigration(s.Version+1, "identity_risk_global_consumer_validate", migrations.TransactionModeDefault,
		`SET LOCAL lock_timeout='2s'; ALTER TABLE identity.global_authority_consumers VALIDATE CONSTRAINT global_consumer_ack_shape_v2`, "")
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{expand, validate}, nil
}

const riskGlobalConsumerExpandSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE identity.global_authority_consumers
 DROP CONSTRAINT global_consumer_ack_shape,
 ADD CONSTRAINT global_consumer_ack_shape_v2 CHECK(
 (state='pending' AND acknowledged_at IS NULL AND (drain_after IS NULL OR (consumer_id='identity/oauth/proxy' AND isfinite(drain_after)))) OR
 (consumer_id='identity/oauth/proxy' AND state='applied' AND drain_after IS NOT NULL AND isfinite(drain_after)
 AND acknowledged_at IS NOT NULL AND isfinite(acknowledged_at) AND acknowledged_at>=drain_after) OR
 (consumer_id='identity/risk' AND state='applied' AND drain_after IS NULL
 AND acknowledged_at IS NOT NULL AND isfinite(acknowledged_at))) NOT VALID;`
