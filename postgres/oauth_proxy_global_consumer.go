package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// OAuthProxyGlobalConsumerScope selects one original production compromise.
// IDs are locators, not authority. The configured worker owns its primary pool
// and the exact frozen selected-pair contract, never a request-selected one.
type OAuthProxyGlobalConsumerScope struct {
	AuthorityID     string
	CascadeID       identity.CascadeID
	SourceCommandID identity.CommandID
}

// OAuthProxyGlobalConsumerAdmission describes the original committed trigger.
// It does not assert local retirement or whole-cascade completion.
type OAuthProxyGlobalConsumerAdmission struct {
	Scope                                   OAuthProxyGlobalConsumerScope
	BeforeVersion, AfterVersion             uint64
	RequestedAt, DrainAfter, AcknowledgedAt time.Time
}

func (OAuthProxyGlobalConsumerScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthProxyGlobalConsumerScope(redacted)"))
}
func (OAuthProxyGlobalConsumerAdmission) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuthProxyGlobalConsumerAdmission(redacted)"))
}

// LockOAuthProxyGlobalConsumer locks the original source and proxy consumer
// within the caller's transaction. No event input or current epoch alone can
// fabricate an admission. Only a committed compromise and the frozen contract
// match are accepted; a later global advance does not replace this source.
func LockOAuthProxyGlobalConsumer(ctx context.Context, tx pgx.Tx, scope OAuthProxyGlobalConsumerScope, contract StatusConsumerContract) (OAuthProxyGlobalConsumerAdmission, error) {
	var zero OAuthProxyGlobalConsumerAdmission
	_, cascadeErr := identity.ParseCascadeID(string(scope.CascadeID))
	_, commandErr := identity.ParseCommandID(string(scope.SourceCommandID))
	if ctx == nil || nilQueryDependency(tx) || !queryScopeText(scope.AuthorityID) || cascadeErr != nil || commandErr != nil || contract.Version == 0 || contract.Fingerprint == ([32]byte{}) {
		return zero, identity.InvalidInputError{Field: "oauth_proxy_global_consumer"}
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(scope.SourceCommandID))
	var before, after, state, event string
	var version uint32
	var fingerprint []byte
	var requested time.Time
	var drainAfter, acknowledged *time.Time
	err := tx.QueryRow(ctx, lockOAuthProxyGlobalConsumerSQL, scope.AuthorityID, string(scope.CascadeID), command).Scan(&before, &after, &requested, &event, &version, &fingerprint, &state, &drainAfter, &acknowledged)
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
	out := OAuthProxyGlobalConsumerAdmission{Scope: scope, BeforeVersion: prior, AfterVersion: next, RequestedAt: requested.UTC()}
	if drainAfter != nil {
		out.DrainAfter = drainAfter.UTC()
	}
	if acknowledged != nil {
		out.AcknowledgedAt = acknowledged.UTC()
	}
	return out, nil
}

// PrepareOAuthProxyGlobalConsumer latches the earliest safe scan time once,
// after observing the committed source on its primary. This waits out bound
// in-flight preview writers without relying on process/primary clock agreement
// or treating the source's pre-commit occurrence time as its commit time.
// Repeated reads never restart this deadline. The caller owns commit/rollback.
func PrepareOAuthProxyGlobalConsumer(ctx context.Context, tx pgx.Tx, scope OAuthProxyGlobalConsumerScope, contract StatusConsumerContract, writerLifetime time.Duration) (OAuthProxyGlobalConsumerAdmission, error) {
	if writerLifetime <= 0 || writerLifetime > 20*time.Second {
		return OAuthProxyGlobalConsumerAdmission{}, identity.InvalidInputError{Field: "oauth_proxy_global_writer_lifetime"}
	}
	admission, err := LockOAuthProxyGlobalConsumer(ctx, tx, scope, contract)
	if err != nil || !admission.DrainAfter.IsZero() {
		return admission, err
	}
	// PostgreSQL stores microseconds; never round the writer grace downward.
	microseconds := (writerLifetime + time.Microsecond - 1) / time.Microsecond
	err = tx.QueryRow(ctx, `UPDATE identity.global_authority_consumers
 SET drain_after=clock_timestamp()+($2::bigint * interval '1 microsecond')
 WHERE cascade_id=$1 AND consumer_id='identity/oauth/proxy' AND state='pending' AND drain_after IS NULL
 RETURNING drain_after`, string(scope.CascadeID), int64(microseconds)).Scan(&admission.DrainAfter)
	if err != nil {
		return OAuthProxyGlobalConsumerAdmission{}, readFailure(ctx, err)
	}
	admission.DrainAfter = admission.DrainAfter.UTC()
	return admission, nil
}

// AcknowledgeOAuthProxyGlobalConsumer is the native proxy consumer's terminal
// hook. The caller must have proved both actual frozen custody origins exhausted
// using their durable native checkpoints before calling it. It re-locks the
// same original admission and records only this consumer, not cascade success.
// Commit belongs to the caller; an unknown commit must be read back via Lock.
func AcknowledgeOAuthProxyGlobalConsumer(ctx context.Context, tx pgx.Tx, scope OAuthProxyGlobalConsumerScope, contract StatusConsumerContract) (OAuthProxyGlobalConsumerAdmission, error) {
	admission, err := LockOAuthProxyGlobalConsumer(ctx, tx, scope, contract)
	if err != nil || !admission.AcknowledgedAt.IsZero() {
		return admission, err
	}
	if admission.DrainAfter.IsZero() {
		return OAuthProxyGlobalConsumerAdmission{}, identity.ConflictError{}
	}
	err = tx.QueryRow(ctx, `UPDATE identity.global_authority_consumers SET state='applied',acknowledged_at=clock_timestamp()
 WHERE cascade_id=$1 AND consumer_id='identity/oauth/proxy' AND state='pending' AND drain_after<=clock_timestamp() RETURNING acknowledged_at`, string(scope.CascadeID)).Scan(&admission.AcknowledgedAt)
	if err != nil || ctx.Err() != nil {
		return OAuthProxyGlobalConsumerAdmission{}, readFailure(ctx, err)
	}
	admission.AcknowledgedAt = admission.AcknowledgedAt.UTC()
	return admission, nil
}

const lockOAuthProxyGlobalConsumerSQL = `SELECT c.before_version::text,c.after_version::text,c.requested_at,c.event_id,
 m.contract_version,m.contract_fingerprint,m.state,m.drain_after,m.acknowledged_at
 FROM identity.global_authority_cascades c
 JOIN identity.global_authority_consumers m USING(cascade_id)
 JOIN identity.global_authorities g ON g.authority_id=c.authority_id
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(c.partition_id,c.operation,c.command_key)
 WHERE c.authority_id=$1 AND c.cascade_id=$2 AND c.command_key=$3 AND c.generation=1
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.event_type='authority.global_compromised.v1'
 AND c.state='pending' AND g.version>=c.after_version AND j.state='committed'
 AND m.consumer_id='identity/oauth/proxy' FOR UPDATE OF m FOR SHARE OF g`
