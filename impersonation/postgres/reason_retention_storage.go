package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/jackc/pgx/v5"
)

// Page first on the existing tenant/grant primary key. Eligibility filtering
// here could turn a returned-row limit into an unbounded held/live-history scan.
const reasonErasurePageSQL = `SELECT grant_id FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND grant_id>$2 COLLATE "C" ORDER BY grant_id COLLATE "C" LIMIT $3`

const reasonErasureEvidenceSQL = `SELECT g.requester_id,g.target_id,g.request_digest,g.encrypted_payload,
 g.requested_at,g.expires_at,g.required_approvals,
 GREATEST(g.expires_at,a.expires_at,d.denied_at,r.revoked_at,s.stopped_at,p.decided_at),
 ARRAY(SELECT participant FROM unnest(ARRAY[g.requester_id::text,g.target_id::text,
 a.actor_id::text,a.target_id::text,a.approver_id::text,d.denier_id::text,r.revoker_id::text,
 s.actor_id::text,s.target_id::text]||p.reviewers) participant WHERE participant IS NOT NULL GROUP BY participant ORDER BY participant COLLATE "C")
 FROM identity_impersonation.grants g
 LEFT JOIN identity_impersonation.active_grants a USING(tenant_id,grant_id)
 LEFT JOIN identity_impersonation.denials d USING(tenant_id,grant_id)
 LEFT JOIN identity_impersonation.revocations r USING(tenant_id,grant_id)
 LEFT JOIN identity_impersonation.stops s USING(tenant_id,grant_id)
 LEFT JOIN LATERAL (SELECT max(decided_at) decided_at,coalesce(array_agg(approver_id::text),'{}'::text[]) reviewers
  FROM identity_impersonation.approvals WHERE tenant_id=g.tenant_id AND grant_id=g.grant_id) p ON true
 WHERE g.tenant_id=$1 AND g.grant_id=$2`

const reasonErasureHoldLockSQL = `SELECT user_id,legal_hold,legal_hold_version::text
 FROM identity.users WHERE tenant_id=$1 AND user_id=ANY($2::text[]) ORDER BY user_id COLLATE "C" FOR UPDATE NOWAIT`

const reasonErasureGrantLockSQL = `SELECT grant_id FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND grant_id=$2 FOR UPDATE NOWAIT`

const reasonErasureInsertSQL = `INSERT INTO identity_impersonation.reason_erasures
 (tenant_id,grant_id,requester_id,target_id,request_digest,scope,policy_id,policy_version,required_approvals,
 retention_policy_version,retention_period_us,latest_source_at,erased_at)
 VALUES($1,$2,$3,$4,$5,$6::text[],$7,$8::numeric,$9,$10::numeric,$11,$12,$13)`

type reasonErasureEvidence struct {
	grant        grantRecord
	required     int16
	latest       time.Time
	participants []string
}

// V10 permits 32 reviewers. The original, activation, denial, revocation and
// stop projections name at most nine additional identities before lineage
// validation collapses their required overlaps.
const maximumReasonErasureParticipants = 32 + 9

type reasonErasureReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readReasonErasureEvidence(ctx context.Context, q reasonErasureReader, tenant identity.TenantID, id impersonation.GrantID) (reasonErasureEvidence, error) {
	var e reasonErasureEvidence
	e.grant.tenant, e.grant.id = tenant, id
	var digest []byte
	err := q.QueryRow(ctx, reasonErasureEvidenceSQL, string(tenant), string(id)).Scan(
		&e.grant.requester, &e.grant.target, &digest, &e.grant.payload, &e.grant.requestedAt, &e.grant.expiresAt,
		&e.required, &e.latest, &e.participants)
	if err != nil || len(digest) != 32 || e.required < 0 || e.required > 32 ||
		len(e.participants) < 2 || len(e.participants) > maximumReasonErasureParticipants {
		return reasonErasureEvidence{}, storageReadError(ctx)
	}
	copy(e.grant.digest[:], digest)
	e.grant.requestedAt, e.grant.expiresAt, e.latest = e.grant.requestedAt.UTC(), e.grant.expiresAt.UTC(), e.latest.UTC()
	if !validStorageID(string(e.grant.requester)) || !validStorageID(string(e.grant.target)) || e.grant.requester == e.grant.target ||
		!storageExactTime(e.grant.requestedAt) || !storageExactTime(e.grant.expiresAt) || !storageExactTime(e.latest) || e.latest.Before(e.grant.expiresAt) {
		return reasonErasureEvidence{}, storageReadError(ctx)
	}
	for i, subject := range e.participants {
		if !validStorageID(subject) || i > 0 && subject <= e.participants[i-1] {
			return reasonErasureEvidence{}, storageReadError(ctx)
		}
	}
	return e, nil
}

func lockReasonErasureHolds(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, participants []string) (bool, error) {
	rows, err := tx.Query(ctx, reasonErasureHoldLockSQL, string(tenant), participants)
	if err != nil {
		return false, storageReadError(ctx)
	}
	defer rows.Close()
	held, count := false, 0
	for rows.Next() {
		var subject, version string
		var current bool
		if rows.Scan(&subject, &current, &version) != nil || count >= len(participants) || subject != participants[count] {
			return false, storageReadError(ctx)
		}
		parsed, err := strconv.ParseUint(version, 10, 64)
		if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != version {
			return false, storageReadError(ctx)
		}
		held = held || current
		count++
	}
	if rows.Err() != nil || ctx.Err() != nil || count != len(participants) {
		return false, storageReadError(ctx)
	}
	return held, nil
}

func (s *Service) eraseExpiredGrantReasons(ctx context.Context, tenant identity.TenantID, id impersonation.GrantID) (bool, error) {
	observed, err := readReasonErasureEvidence(ctx, s.pool.Raw(), tenant, id)
	if err != nil {
		return false, err
	}
	if len(observed.grant.payload) == 0 {
		return false, nil
	}
	g := observed.grant
	// Custody providers must never run while holding primary identity locks.
	original, err := openRequest(ctx, s.config.Envelopes, tenant, id, g.requester, g.target, g.digest, g.payload)
	if err != nil || original.request.Policy().RequiredApprovals() != int(observed.required) {
		return false, storageReadError(ctx)
	}
	tx, err := s.pool.Raw().Begin(ctx)
	if err != nil {
		return false, storageReadError(ctx)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Native lifecycle writers may already hold the original grant before
	// checking participants. Maintenance must not wait while taking the opposite
	// identity-first order; NOWAIT releases all acquired locks on contention.
	held, err := lockReasonErasureHolds(ctx, tx, tenant, observed.participants)
	if err != nil || held {
		return false, err
	}
	var lockedID string
	if err := tx.QueryRow(ctx, reasonErasureGrantLockSQL, string(tenant), string(id)).Scan(&lockedID); err != nil || lockedID != string(id) {
		return false, storageReadError(ctx)
	}
	current, err := readReasonErasureEvidence(ctx, tx, tenant, id)
	if err != nil {
		return false, err
	}
	if len(current.grant.payload) == 0 {
		return false, nil
	}
	if !slices.Equal(observed.participants, current.participants) || !bytes.Equal(g.payload, current.grant.payload) ||
		g.digest != current.grant.digest || g.requester != current.grant.requester || g.target != current.grant.target ||
		!g.requestedAt.Equal(current.grant.requestedAt) || !g.expiresAt.Equal(current.grant.expiresAt) || observed.required != current.required {
		return false, impersonation.ErrConflict
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return false, storageReadError(ctx)
	}
	now = now.UTC()
	eligibleAt := current.latest.Add(s.config.ReasonRetentionPeriod)
	if !storageExactTime(now) || !storageExactTime(eligibleAt) {
		return false, storageReadError(ctx)
	}
	if now.Before(eligibleAt) {
		return false, nil
	}
	status, err := s.statusProjections(ctx, tx)
	if err != nil {
		return false, err
	}
	query, decode := configurableQuorumSnapshotSQL, decodeConfigurableQuorumSnapshot
	if current.required == 0 {
		query, decode = directQuorumSnapshotSQL, decodeDirectQuorumSnapshot
		if status {
			query = directStatusSnapshotSQL
		}
	} else if current.required > 1 && status {
		query = configurableStatusSnapshotSQL
	} else if current.required == 1 && status {
		// Status-origin revocation leaves no ordinary revocation row, so only the
		// status-aware projection can decode it as terminal.
		query, decode = statusRevocationSnapshotSQL, decodeFixedQuorumSnapshot
	}
	rows, err := tx.Query(ctx, query, string(tenant), string(id))
	if err != nil {
		return false, storageReadError(ctx)
	}
	state, err := decode(ctx, rows, id, now)
	if err != nil {
		return false, err
	}
	switch state.Status {
	case impersonation.StatusDenied, impersonation.StatusRevoked, impersonation.StatusStopped, impersonation.StatusExpired:
	default:
		return false, nil
	}
	policy := original.request.Policy()
	_, err = tx.Exec(ctx, reasonErasureInsertSQL, string(tenant), string(id), string(g.requester), string(g.target), g.digest[:],
		original.request.Scope().Permissions(), policy.ID(), strconv.FormatUint(policy.Version(), 10), current.required,
		strconv.FormatUint(s.config.ReasonRetentionPolicyVersion, 10), int64(s.config.ReasonRetentionPeriod/time.Microsecond), current.latest, now)
	if err != nil {
		return false, storageReadError(ctx)
	}
	for _, table := range []string{"approvals", "denials", "revocations", "grants"} {
		_, err := tx.Exec(ctx, `UPDATE identity_impersonation.`+table+` SET encrypted_payload=''::bytea WHERE tenant_id=$1 AND grant_id=$2`, string(tenant), string(id))
		if err != nil {
			return false, storageReadError(ctx)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		// A failed acknowledgement may have committed; the immutable marker and
		// empty payload make retry idempotent without another result journal.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false, err
		}
		return false, storageReadError(ctx)
	}
	return true, nil
}
