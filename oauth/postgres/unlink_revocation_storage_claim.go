package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// Claimed is true only after the primary acknowledged committing the sole
// invocation marker. A duplicate (including a live invocation) never receives
// ciphertext. An ambiguous commit never permits a provider call.
type unlinkRevocationClaim struct {
	State         UnlinkProviderRevocationState
	Claimed       bool
	Invocation    [16]byte
	Until         time.Time
	Prepared      rpPreparedTokenSet
	Configuration [32]byte
}

func (unlinkRevocationClaim) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.unlinkRevocationClaim(redacted)"))
}

func (unlinkRevocationClaim) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (c unlinkRevocationClaim) MarshalText() ([]byte, error) { return c.MarshalJSON() }

func unlinkRevocationStorageContext(ctx context.Context, link *LinkService) (context.Context, context.CancelFunc, error) {
	if ctx == nil || link == nil || link.pool == nil || link.pool.Raw() == nil || link.config == nil {
		return nil, nil, identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	c := link.config()
	if !rpSchemaName(c.Schema) || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, nil, identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	bounded, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	return bounded, cancel, nil
}

func rollbackUnlinkRevocation(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}

func claimUnlinkRevocation(ctx context.Context, link *LinkService, scope unlinkRevocationScope, window time.Duration) (out unlinkRevocationClaim, err error) {
	if window < time.Millisecond || window > 30*time.Second {
		return out, identity.InvalidInputError{Field: "oauth_unlink_revocation_window"}
	}
	args, err := scope.arguments()
	if err != nil {
		return out, err
	}
	bounded, cancel, err := unlinkRevocationStorageContext(ctx, link)
	if err != nil {
		return out, err
	}
	defer cancel()
	tx, err := link.pool.Raw().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return out, rpTokenVaultFailure(bounded, false)
	}
	defer rollbackUnlinkRevocation(tx)
	schema := rpQuotedSchema(link.config().Schema)
	var state string
	var expires, now time.Time
	var invocationUntil *time.Time
	err = tx.QueryRow(bounded, `SELECT state,expires_at,invocation_until,clock_timestamp()
 FROM `+schema+`.unlink_revocations WHERE `+unlinkRevocationExactScope+` FOR UPDATE`, args...).Scan(&state, &expires, &invocationUntil, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return unlinkRevocationClaim{State: UnlinkProviderRevocationNone}, nil
	}
	if err != nil {
		return out, rpTokenVaultFailure(bounded, false)
	}
	out.State = UnlinkProviderRevocationState(state)
	if state != string(UnlinkProviderRevocationPending) && state != string(UnlinkProviderRevocationInvoking) {
		return out, nil
	}
	expired := !now.Before(expires) || state == string(UnlinkProviderRevocationInvoking) && (invocationUntil == nil || !now.Before(*invocationUntil))
	if expired {
		out.State = UnlinkProviderRevocationNotSent
		if state == string(UnlinkProviderRevocationInvoking) {
			out.State = UnlinkProviderRevocationUnknown
		}
		updateArgs := append(args, state, string(out.State))
		tag, updateErr := tx.Exec(bounded, `UPDATE `+schema+`.unlink_revocations SET state=$8,token_ciphertext=NULL,settled_at=clock_timestamp()
 WHERE `+unlinkRevocationExactScope+` AND state=$7`, updateArgs...)
		if updateErr != nil || tag.RowsAffected() != 1 || tx.Commit(bounded) != nil {
			return unlinkRevocationClaim{}, rpTokenVaultFailure(bounded, true)
		}
		return out, nil
	}
	if state == string(UnlinkProviderRevocationInvoking) {
		return out, nil
	}

	// This read does not open the envelope. Only the worker that receives an
	// acknowledged marker may authenticate and open the detached original frame.
	statement := strings.ReplaceAll(unlinkRevocationGrantReadSQL, "@schema@", schema)
	out.Prepared, err = scanProviderRefreshVault(tx.QueryRow(bounded, statement, args...), scope.TenantID, scope.UserID, scope.AccountID)
	if err != nil {
		return unlinkRevocationClaim{}, rpTokenVaultFailure(bounded, false)
	}
	complete := false
	ciphertext := out.Prepared.Ciphertext
	defer func() {
		if !complete {
			clear(ciphertext)
			out = unlinkRevocationClaim{}
		}
	}()
	var configuration []byte
	if err := tx.QueryRow(bounded, `SELECT configuration_digest FROM `+schema+`.unlink_revocations WHERE `+unlinkRevocationExactScope, args...).Scan(&configuration); err != nil || len(configuration) != 32 {
		return out, rpTokenVaultFailure(bounded, false)
	}
	copy(out.Configuration[:], configuration)
	if out.Configuration == ([32]byte{}) || out.Prepared.Binding.AccountVersion != scope.BeforeVersion {
		return out, identity.ForbiddenError{}
	}
	if _, err := rand.Read(out.Invocation[:]); err != nil || out.Invocation == ([16]byte{}) {
		return out, identity.UnavailableError{}
	}
	updateArgs := append(args, out.Invocation[:], window.Microseconds())
	err = tx.QueryRow(bounded, `UPDATE `+schema+`.unlink_revocations
 SET state='invoking',invocation_id=$7,invocation_until=least(expires_at,clock_timestamp()+$8::bigint*interval '1 microsecond')
 WHERE `+unlinkRevocationExactScope+` AND state='pending' AND expires_at>clock_timestamp() RETURNING invocation_until`, updateArgs...).Scan(&out.Until)
	if err != nil {
		return out, rpTokenVaultFailure(bounded, true)
	}
	if err := tx.Commit(bounded); err != nil || bounded.Err() != nil {
		return out, rpTokenVaultFailure(bounded, true)
	}
	out.State, out.Claimed = UnlinkProviderRevocationInvoking, true
	complete = true
	return out, nil
}

// Settlement never retries provider IO. Positive results require the exact
// acknowledged marker while still live; an expired invocation is unknown even
// if a late caller presents a positive result. Every terminal transition erases.
func settleUnlinkRevocation(ctx context.Context, link *LinkService, scope unlinkRevocationScope, claim unlinkRevocationClaim, outcome UnlinkProviderRevocationState) error {
	if !claim.Claimed || claim.State != UnlinkProviderRevocationInvoking || claim.Invocation == ([16]byte{}) ||
		(outcome != UnlinkProviderRevocationAcknowledged && outcome != UnlinkProviderRevocationRefused && outcome != UnlinkProviderRevocationUnknown && outcome != UnlinkProviderRevocationNotSent) {
		return identity.ForbiddenError{}
	}
	args, err := scope.arguments()
	if err != nil {
		return err
	}
	bounded, cancel, err := unlinkRevocationStorageContext(ctx, link)
	if err != nil {
		return err
	}
	defer cancel()
	args = append(args, claim.Invocation[:], string(outcome))
	schema := rpQuotedSchema(link.config().Schema)
	var actual string
	err = link.pool.Raw().QueryRow(bounded, `UPDATE `+schema+`.unlink_revocations
 SET state=CASE WHEN invocation_until>clock_timestamp() AND expires_at>clock_timestamp() THEN $8 ELSE 'unknown' END,
 token_ciphertext=NULL,settled_at=clock_timestamp()
 WHERE `+unlinkRevocationExactScope+` AND state='invoking' AND invocation_id=$7 RETURNING state`, args...).Scan(&actual)
	if errors.Is(err, pgx.ErrNoRows) {
		// A lost settlement acknowledgement is recoverable by the same marker,
		// without opening ciphertext or authorizing another remote invocation.
		err = link.pool.Raw().QueryRow(bounded, `SELECT state FROM `+schema+`.unlink_revocations
 WHERE `+unlinkRevocationExactScope+` AND invocation_id=$7 AND token_ciphertext IS NULL`, args[:7]...).Scan(&actual)
	}
	if err != nil {
		return rpTokenVaultFailure(bounded, true)
	}
	if actual != string(outcome) {
		return identity.ConflictError{}
	}
	return nil
}

func readUnlinkRevocationState(ctx context.Context, link *LinkService, scope unlinkRevocationScope) (UnlinkProviderRevocationState, error) {
	args, err := scope.arguments()
	if err != nil {
		return "", err
	}
	bounded, cancel, err := unlinkRevocationStorageContext(ctx, link)
	if err != nil {
		return "", err
	}
	defer cancel()
	var state string
	err = link.pool.Raw().QueryRow(bounded, `SELECT state FROM `+rpQuotedSchema(link.config().Schema)+`.unlink_revocations
 WHERE `+unlinkRevocationExactScope, args...).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return UnlinkProviderRevocationNone, nil
	}
	if err != nil {
		return "", rpTokenVaultFailure(bounded, false)
	}
	return UnlinkProviderRevocationState(state), nil
}

const unlinkRevocationExactScope = `tenant_id=$1 AND user_id=$2 AND account_id=$3 AND command_id=$4
 AND previous_version=$5::numeric AND result_version=$6::numeric AND account_version=$5::numeric`

const unlinkRevocationGrantReadSQL = `SELECT provider_id,issuer,client_id,configuration_version::text,
 account_version::text,social_link_version::text,version::text,social_connection_version::text,
 array_to_string(requested_scopes,' '),array_to_string(granted_scopes,' '),scope_reported,
 received_at_seconds,received_at_nanoseconds,access_expires_at_seconds,access_expires_at_nanoseconds,token_ciphertext
 FROM @schema@.unlink_revocations WHERE ` + unlinkRevocationExactScope + ` AND state='pending' AND expires_at>clock_timestamp()`

// expireUnlinkRevocations is a bounded erasure operation, not a scheduler.
// Existing lifecycle dispatch or explicit maintenance may call it; it cannot
// claim a pending item or retry an invoking item.
func expireUnlinkRevocations(ctx context.Context, link *LinkService, tenant identity.TenantID, limit int) (int64, error) {
	if limit < 1 || limit > 100 {
		return 0, identity.InvalidInputError{Field: "oauth_unlink_revocation_limit"}
	}
	if _, err := identity.ParseIdentifierID(string(tenant)); err != nil {
		return 0, identity.InvalidInputError{Field: "oauth_unlink_revocation_tenant"}
	}
	bounded, cancel, err := unlinkRevocationStorageContext(ctx, link)
	if err != nil {
		return 0, err
	}
	defer cancel()
	statement := strings.ReplaceAll(unlinkRevocationExpireSQL, "@schema@", rpQuotedSchema(link.config().Schema))
	tag, err := link.pool.Raw().Exec(bounded, statement, string(tenant), limit)
	if err != nil {
		return 0, rpTokenVaultFailure(bounded, true)
	}
	return tag.RowsAffected(), nil
}

const unlinkRevocationExpireSQL = `WITH expired AS (
 SELECT tenant_id,user_id,account_id,command_id,previous_version,result_version,state
 FROM @schema@.unlink_revocations WHERE tenant_id=$1 AND token_ciphertext IS NOT NULL
 AND least(expires_at,coalesce(invocation_until,expires_at))<=statement_timestamp()
 ORDER BY least(expires_at,coalesce(invocation_until,expires_at)),command_id LIMIT $2 FOR UPDATE SKIP LOCKED
)
UPDATE @schema@.unlink_revocations AS custody
 SET state=CASE WHEN expired.state='invoking' THEN 'unknown' ELSE 'not_sent' END,
 token_ciphertext=NULL,settled_at=clock_timestamp()
 FROM expired WHERE custody.tenant_id=expired.tenant_id AND custody.user_id=expired.user_id
 AND custody.account_id=expired.account_id AND custody.command_id=expired.command_id
 AND custody.previous_version=expired.previous_version AND custody.result_version=expired.result_version
 AND custody.account_version=expired.previous_version AND custody.state=expired.state`
