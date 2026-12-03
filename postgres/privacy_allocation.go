package postgres

import (
	"context"
	"fmt"
	"io"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
)

// privacyAllocation is provisional same-Work metadata, not a committed job or
// snapshot/cut authority. The protected owner must still verify current native
// session/proof/policy, capture all cuts and persist admission/audit/lifecycle
// before the existing coordinator can commit. It cannot be exposed as queued.
type privacyAllocation struct {
	exportID                                        identity.PrivacyExportJobID
	identityVersion, authorityVersion, privacyEpoch uint64
	lifecycleSequence                               uint64
	requestedAtMicroseconds                         int64
	intentDigest                                    [32]byte
	cutCapture                                      *privacyCutCaptureState
}

func (privacyAllocation) Format(s fmt.State, verb rune) {
	_, _ = io.WriteString(s, "postgres.privacyAllocation(redacted)")
}

// allocatePrivacyExport is private native storage inside the sole Work. It
// locks the exact user aggregate before primary time, checks every expected
// version and destructive disposition, observes the committed lifecycle
// sequence after the lock, generates the export ID and advances
// only privacy epoch. It never opens/closes a transaction or caches authority.
// Failure poisons Work even if a future caller ignores the error. Public
// privacy execution remains closed until the complete protected owner exists.
func allocatePrivacyExport(ctx context.Context, w Work, c identity.PrivacyExportRequestCommand) (privacyAllocation, error) {
	zero := privacyAllocation{}
	if err := w.usable(); err != nil {
		return zero, err
	}
	fail := func(err error) (privacyAllocation, error) { return zero, w.fail(w.state.ctx, err) }
	if ctx == nil || c.Binding != w.state.binding || w.state.privacyAllocation != nil {
		return fail(invalidWork())
	}
	digest, err := identity.PrivacyExportIntentDigest(c)
	if err != nil {
		return fail(invalidWork())
	}
	fence, err := readLockedPrivacyUser(ctx, w, c.Binding)
	if err != nil {
		return fail(err)
	}
	parse := func(raw string) (uint64, bool) {
		n, e := strconv.ParseUint(raw, 10, 64)
		return n, e == nil && n > 0 && strconv.FormatUint(n, 10) == raw
	}
	v, vok := parse(fence.version)
	a, aok := parse(fence.authority)
	p, pok := parse(fence.epoch)
	current := identity.User{ID: identity.UserID(fence.user), TenantID: identity.TenantID(fence.tenant), Status: identity.Status(fence.status), Version: v}
	if !vok || !aok || !pok || current.Validate(c.Binding.TenantID) != nil || current.ID != c.Binding.UserID || fence.disposition != "idle" && fence.disposition != "anonymization-pending" && fence.disposition != "deletion-pending" {
		return fail(identity.UnavailableError{})
	}
	if current.Status != identity.StatusActive || fence.disposition != "idle" {
		return fail(identity.ForbiddenError{})
	}
	if v != c.ExpectedIdentityVersion || a != c.ExpectedAuthorityVersion || p != c.ExpectedPrivacyEpoch || p == math.MaxUint64 {
		return fail(identity.ConflictError{})
	}
	// Start a fresh primary statement after taking the identity lock. A join
	// in the locking statement could retain a snapshot from before a lock wait.
	sequence, err := lockedPrivacyLifecycleSequence(ctx, w)
	if err != nil {
		return fail(err)
	}
	// No transaction-start timestamp or pre-lock wall time may stand in for the
	// primary observation after a concurrent lifecycle writer releases its lock.
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	id, err := identity.NewPrivacyExportJobID()
	if err != nil {
		return fail(identity.UnavailableError{})
	}
	changed, err := w.Exec(ctx, `UPDATE identity.users SET privacy_epoch=privacy_epoch+1
 WHERE tenant_id=$1 AND user_id=$2 AND privacy_epoch::text=$3 AND privacy_disposition='idle'`, string(c.Binding.TenantID), string(c.Binding.UserID), fence.epoch)
	if err != nil {
		return zero, err
	}
	if changed != 1 {
		return fail(identity.ConflictError{})
	}
	result := privacyAllocation{exportID: id, identityVersion: v, authorityVersion: a, privacyEpoch: p + 1,
		lifecycleSequence: sequence, requestedAtMicroseconds: now.UnixMicro(), intentDigest: digest}
	w.state.privacyAllocation = &result
	return result, nil
}

type privacyUserFence struct{ tenant, user, status, version, authority, epoch, disposition string }

func readLockedPrivacyUser(ctx context.Context, w Work, binding identity.CommandBinding) (privacyUserFence, error) {
	rows, err := w.Query(ctx, `SELECT tenant_id,user_id,status,version::text,authority_version::text,privacy_epoch::text,privacy_disposition
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, string(binding.TenantID), string(binding.UserID))
	if err != nil {
		return privacyUserFence{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return privacyUserFence{}, err
		}
		return privacyUserFence{}, identity.ForbiddenError{}
	}
	var fence privacyUserFence
	if err := rows.Scan(&fence.tenant, &fence.user, &fence.status, &fence.version, &fence.authority, &fence.epoch, &fence.disposition); err != nil {
		return privacyUserFence{}, err
	}
	if rows.Next() || string(binding.TenantID) != fence.tenant || string(binding.UserID) != fence.user {
		return privacyUserFence{}, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return privacyUserFence{}, err
	}
	return fence, nil
}

const privacyLifecycleSequenceSQL = `SELECT position::text FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`

// Only the allocation phase calls this after its exact user lock. No position
// means the native writer cohort has not established a visible frontier for
// this user; never fall back to a timestamp, epoch or aggregate version.
func lockedPrivacyLifecycleSequence(ctx context.Context, w Work) (uint64, error) {
	binding := w.state.binding
	rows, err := w.Query(ctx, privacyLifecycleSequenceSQL, string(binding.TenantID), string(binding.UserID))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, identity.UnavailableError{}
	}
	var raw string
	if err := rows.Scan(&raw); err != nil {
		return 0, err
	}
	if rows.Next() {
		return 0, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	sequence, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || sequence == 0 || strconv.FormatUint(sequence, 10) != raw {
		return 0, identity.UnavailableError{}
	}
	return sequence, nil
}
