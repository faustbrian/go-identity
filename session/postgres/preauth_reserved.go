package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// ReadPreAuth loads the exact original private projection from the borrowed
// primary transaction. It checks physical index/record agreement but not active
// state, expiry, cookie possession, reservation or user authority. IDs alone
// cannot authenticate a flow. The native owner must freeze/verify original
// request intent and cookie, then invoke locked admission in the same unit.
// Retained reserved/terminal records remain structural historical data only.
// No time is sampled, validity renewed, lock acquired or callback invoked.
// Missing scope is Forbidden; corrupt/storage failures are Unavailable;
// malformed/nil inputs are InvalidInput. All errors are redacted and bounded.
func ReadPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID) (session.PreAuthTransaction, error) {
	return readSelectedPreAuth(ctx, q, c, tenant, id, session.PreAuthProviderBinding{})
}

// ReadProviderPreAuth loads the exact original bytes for the trusted selected
// One Tap browser provider and mode from primary custody. Wrong profiles deny
// without returning a flow. This is not cookie possession, a live state check, or
// permission to consume the record; no original authority is renewed.
func ReadProviderPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID, selected session.PreAuthProviderBinding) (session.PreAuthTransaction, error) {
	if selected.Mode != session.PreAuthProviderCallback && selected.Mode != session.PreAuthProviderRedirect {
		return session.PreAuthTransaction{}, identity.InvalidInputError{Field: "session_preauth_provider"}
	}
	return readSelectedPreAuth(ctx, q, c, tenant, id, selected)
}

func readSelectedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID, selected session.PreAuthProviderBinding) (session.PreAuthTransaction, error) {
	return readPreAuthProfile(ctx, q, c, tenant, id, selected, false)
}

// ReadSSORecoveryPreAuth loads only the exact original scoped SSO recovery
// record from the borrowed primary. It validates physical index agreement,
// not expiry, cookie possession, capability, membership or consumption rights.
// The consumer must check the original Scope and possession separately.
func ReadSSORecoveryPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID) (session.PreAuthTransaction, error) {
	return readPreAuthProfile(ctx, q, c, tenant, id, session.PreAuthProviderBinding{}, true)
}

func readPreAuthProfile[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID, selected session.PreAuthProviderBinding, recovery bool) (session.PreAuthTransaction, error) {
	return readPreAuthOwner(ctx, q, c, tenant, id, preAuthIssueProfile{provider: selected, recovery: recovery})
}

func readPreAuthOwner[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.PreAuthTransactionID, profile preAuthIssueProfile) (session.PreAuthTransaction, error) {
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !scopeID(string(tenant)) {
		return session.PreAuthTransaction{}, identity.InvalidInputError{Field: "session_preauth"}
	}
	if _, err := identity.ParsePreAuthTransactionID(string(id)); err != nil {
		return session.PreAuthTransaction{}, identity.InvalidInputError{Field: "session_preauth"}
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	if bounded.Err() != nil {
		return session.PreAuthTransaction{}, readError(bounded, bounded.Err())
	}
	rows, err := q.Query(bounded, `SELECT record,issued_at,expires_at,digest_version,digest,issued_version::text FROM `+pgx.Identifier{c.Schema}.Sanitize()+`.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(tenant), string(id))
	if err != nil {
		return session.PreAuthTransaction{}, readError(bounded, err)
	}
	if nilSessionHandle(rows) {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil || bounded.Err() != nil {
			return session.PreAuthTransaction{}, readError(bounded, err)
		}
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	var indexed preAuthIndexedRecord
	if err = rows.Scan(&indexed.payload, &indexed.issued, &indexed.expires, &indexed.keyVersion, &indexed.digest, &indexed.version); err != nil {
		return session.PreAuthTransaction{}, readError(bounded, err)
	}
	if rows.Next() {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	if err = rows.Err(); err != nil || bounded.Err() != nil {
		return session.PreAuthTransaction{}, readError(bounded, err)
	}
	return indexed.restore(tenant, id, profile)
}

type preAuthIndexedRecord struct {
	payload, digest          []byte
	issued, expires, version string
	keyVersion               int64
}

func (indexed preAuthIndexedRecord) restore(tenant identity.TenantID, id identity.PreAuthTransactionID, profile preAuthIssueProfile) (session.PreAuthTransaction, error) {
	record, err := decodePreAuth(indexed.payload)
	if err != nil {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	s, err := profile.projection(record)
	if err != nil {
		return session.PreAuthTransaction{}, identity.ForbiddenError{}
	}
	sameIdentity := s.Binding.Intent.TenantID == tenant && s.Binding.ID == id
	sameTimeline := s.Binding.IssuedAt.Format(storedTimeLayout) == indexed.issued && s.Binding.ExpiresAt.Format(storedTimeLayout) == indexed.expires
	sameCookie := indexed.keyVersion == int64(s.Cookie.KeyVersion) && subtle.ConstantTimeCompare(indexed.digest, s.Cookie.Sum[:]) == 1
	sameVersion := indexed.version == strconv.FormatUint(s.Version, 10)
	if !sameIdentity || !sameTimeline || !sameCookie || !sameVersion {
		return session.PreAuthTransaction{}, identity.UnavailableError{}
	}
	return record, nil
}

// RequireReservedPreAuth performs read-only exact-owner admission under a share
// lock until the original transaction closes. The complete original binding,
// reservation command/fingerprint/generation and exclusive primary expiry must
// still match. It neither compares an OTP nor consumes/meters/renews the flow.
// The owning sealed callback checks all other current authority and must abort
// or poison on any error; zero/data-only custody grants no execution authority.
func RequireReservedPreAuth[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, record session.PreAuthTransaction, use PreAuthUse) error {
	bounded, stop, s, canonical, err := preAuthContext(ctx, q, c, record)
	if err != nil {
		return err
	}
	defer stop()
	if !use.valid(s) {
		return identity.InvalidInputError{Field: "session_preauth_use"}
	}
	return lockPreAuth(bounded, q, c, record, s, canonical, &use, false)
}

// RebindPreAuth transfers only an exact reserved predecessor to its immediate
// positive successor generation under exclusion. The original record, version,
// cookie, policy and timeline remain unchanged; it never compares/meters a code,
// reactivates state or consumes a flow. Current primary expiry is checked after
// locking. Terminal, mismatched, skipped and overflowing ownership deny.
//
// This is a native SQL operation, NOT takeover/noncommit authorization. The
// owner must derive predecessor and successor from the coordinator's live
// sealed takeover invocation and abort on any error. A lease timeout, caller
// generation or connection failure cannot independently authorize invocation.
// No journal, transaction closure, release mechanism or callback is introduced.
func RebindPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.PreAuthTransaction, previous PreAuthUse, next uint64) error {
	bounded, stop, s, canonical, err := preAuthContext(ctx, q, c, record)
	if err != nil {
		return err
	}
	defer stop()
	if !previous.valid(s) || previous.Generation == ^uint64(0) || next != previous.Generation+1 {
		return identity.InvalidInputError{Field: "session_preauth_use"}
	}
	if err = lockPreAuth(bounded, q, c, record, s, canonical, &previous, true); err != nil {
		return err
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(previous.Command.CommandID))
	count, err := q.Exec(bounded, `UPDATE `+pgx.Identifier{c.Schema}.Sanitize()+`.preauth_transactions SET generation=$3::numeric WHERE tenant_id=$1 AND flow_id=$2 AND state='reserved' AND version=$4::numeric AND command_id=$5 AND fingerprint=$6 AND generation=$7::numeric`, string(s.Binding.Intent.TenantID), string(s.Binding.ID), strconv.FormatUint(next, 10), strconv.FormatUint(s.Version+1, 10), command, previous.Fingerprint[:], strconv.FormatUint(previous.Generation, 10))
	return preAuthWriteResult(bounded, count, err)
}
