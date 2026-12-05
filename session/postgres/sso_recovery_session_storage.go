package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

const maximumSSORecoverySessionRecordBytes = 8192

// This closed private projection is deliberately separate from storedRecord:
// recovery state must never reconstruct an ordinary session or principal. Only
// named lookup and CSRF digests are retained, never their transport credentials.
type storedSSORecoverySession struct {
	Schema              uint32
	TenantID            identity.TenantID
	OrganizationID      string
	RecipientID         identity.UserID
	SessionID           identity.CommandID
	ConsumeCommandID    identity.CommandID
	PreAuthID           identity.PreAuthTransactionID
	CapabilityID        string
	Origin              string
	Audience            string
	PolicyVersion       uint64
	IssuedAt            time.Time
	ExpiresAt           time.Time
	PreAuthExpiresAt    time.Time
	CapabilityExpiresAt time.Time
	Lookup              session.TokenDigest
	CSRF                session.CSRFStateSpec
}

func encodeSSORecoverySession(record session.SSORecoverySession) ([]byte, error) {
	s, err := record.Bindings()
	if err != nil {
		return nil, ErrInvalidRecord
	}
	csrf, err := s.CSRF.Bindings()
	if err != nil {
		return nil, ErrInvalidRecord
	}
	payload, err := json.Marshal(storedSSORecoverySession{
		Schema: 1, TenantID: s.TenantID, OrganizationID: s.OrganizationID, RecipientID: s.RecipientID,
		SessionID: s.SessionID, ConsumeCommandID: s.ConsumeCommandID, PreAuthID: s.PreAuthID,
		CapabilityID: s.CapabilityID, Origin: s.Origin, Audience: s.Audience, PolicyVersion: s.PolicyVersion,
		IssuedAt: s.IssuedAt, ExpiresAt: s.ExpiresAt, PreAuthExpiresAt: s.PreAuthExpiresAt,
		CapabilityExpiresAt: s.CapabilityExpiresAt, Lookup: s.Lookup, CSRF: csrf,
	})
	if err != nil || len(payload) > maximumSSORecoverySessionRecordBytes {
		return nil, ErrInvalidRecord
	}
	return payload, nil
}

func decodeSSORecoverySession(payload []byte) (session.SSORecoverySession, error) {
	invalid := func() (session.SSORecoverySession, error) { return session.SSORecoverySession{}, ErrInvalidRecord }
	if len(payload) == 0 || len(payload) > maximumSSORecoverySessionRecordBytes {
		return invalid()
	}
	var stored storedSSORecoverySession
	if json.Unmarshal(payload, &stored) != nil || stored.Schema != 1 {
		return invalid()
	}
	csrf, err := session.NewCSRFState(stored.CSRF)
	if err != nil {
		return invalid()
	}
	record, err := session.NewSSORecoverySession(session.SSORecoverySessionSpec{
		TenantID: stored.TenantID, OrganizationID: stored.OrganizationID, RecipientID: stored.RecipientID,
		SessionID: stored.SessionID, ConsumeCommandID: stored.ConsumeCommandID, PreAuthID: stored.PreAuthID,
		CapabilityID: stored.CapabilityID, Origin: stored.Origin, Audience: stored.Audience, PolicyVersion: stored.PolicyVersion,
		IssuedAt: stored.IssuedAt, ExpiresAt: stored.ExpiresAt, PreAuthExpiresAt: stored.PreAuthExpiresAt,
		CapabilityExpiresAt: stored.CapabilityExpiresAt, Lookup: stored.Lookup, CSRF: csrf,
	})
	if err != nil {
		return invalid()
	}
	canonical, err := encodeSSORecoverySession(record)
	// bytea retains the exact encoding. Reencoding rejects unknown/duplicate or
	// missing fields, null/short/long digest arrays and alternate timestamps,
	// rather than treating decoder zero-filling as complete retained evidence.
	if err != nil || !bytes.Equal(payload, canonical) {
		return invalid()
	}
	return record, nil
}

// InsertSSORecoverySession stages one immutable original recovery-only record
// through the caller's existing primary transaction, using PreAuthWriter's
// borrowing contract. It never begins/closes a transaction, mints or reveals a
// credential, samples time, renews expiry, consumes authority or writes a journal.
// The trusted native owner must validate/fence the complete protected command,
// original capability and pre-auth before inserting, and abort on every error.
// Duplicate session/consume/grant/flow/named-digest custody returns Forbidden;
// it cannot overwrite or revive an earlier record. Recover ambiguity through
// the original coordinator command, not another insertion or replacement ID.
func InsertSSORecoverySession[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, record session.SSORecoverySession) error {
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute {
		return identity.InvalidInputError{Field: "session_sso_recovery"}
	}
	s, err := record.Bindings()
	if err != nil {
		return identity.InvalidInputError{Field: "session_sso_recovery"}
	}
	payload, err := encodeSSORecoverySession(record)
	if err != nil {
		return identity.InvalidInputError{Field: "session_sso_recovery"}
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	if bounded.Err() != nil {
		return readError(bounded, bounded.Err())
	}
	count, err := q.Exec(bounded, `INSERT INTO `+pgx.Identifier{c.Schema}.Sanitize()+`.sso_recovery_sessions
 (tenant_id,session_id,organization_id,recipient_id,consume_command_id,preauth_id,capability_id,origin,audience,policy_version,
 issued_at,expires_at,preauth_expires_at,capability_expires_at,digest_version,digest,record)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::numeric,$11,$12,$13,$14,$15,$16,$17) ON CONFLICT DO NOTHING`,
		string(s.TenantID), string(s.SessionID), s.OrganizationID, string(s.RecipientID), string(s.ConsumeCommandID), string(s.PreAuthID),
		s.CapabilityID, s.Origin, s.Audience, strconv.FormatUint(s.PolicyVersion, 10),
		s.IssuedAt.UTC().Format(storedTimeLayout), s.ExpiresAt.UTC().Format(storedTimeLayout),
		s.PreAuthExpiresAt.UTC().Format(storedTimeLayout), s.CapabilityExpiresAt.UTC().Format(storedTimeLayout),
		int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], payload)
	return preAuthWriteResult(bounded, count, err)
}

// ReadSSORecoverySession loads only the exact tenant/session key from borrowed
// primary storage, validating the complete canonical projection and physical
// columns. It is structural historical data, not authentication, permission,
// active state, an expiry check or authority to use/consume recovery. It samples
// no clock and does not renew any original time, acquire a lock or read ordinary
// sessions. The native consumer must independently fence all live authority.
// Missing scope is Forbidden. Disposed payloads and corrupt/unavailable storage
// return Unavailable so participant recovery cannot mistake disposal for an
// effect that never committed. Invalid input, cancellation and deadline remain
// classified.
func ReadSSORecoverySession[R SessionRows](ctx context.Context, q SessionQueryer[R], c Config, tenant identity.TenantID, id identity.CommandID) (session.SSORecoverySession, error) {
	if ctx == nil || nilSessionHandle(q) || !validSchema(c.Schema) || c.MaximumDuration <= 0 || c.MaximumDuration > time.Minute || !scopeID(string(tenant)) {
		return session.SSORecoverySession{}, identity.InvalidInputError{Field: "session_sso_recovery"}
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return session.SSORecoverySession{}, identity.InvalidInputError{Field: "session_sso_recovery"}
	}
	bounded, stop := context.WithTimeout(ctx, c.MaximumDuration)
	defer stop()
	if bounded.Err() != nil {
		return session.SSORecoverySession{}, readError(bounded, bounded.Err())
	}
	rows, err := q.Query(bounded, `SELECT tenant_id,session_id,organization_id,recipient_id,consume_command_id,preauth_id,capability_id,
 origin,audience,policy_version::text,issued_at,expires_at,preauth_expires_at,capability_expires_at,digest_version,digest,record
 FROM `+pgx.Identifier{c.Schema}.Sanitize()+`.sso_recovery_sessions WHERE tenant_id=$1 AND session_id=$2`, string(tenant), string(id))
	if err != nil {
		return session.SSORecoverySession{}, readError(bounded, err)
	}
	if nilSessionHandle(rows) {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil || bounded.Err() != nil {
			return session.SSORecoverySession{}, readError(bounded, err)
		}
		return session.SSORecoverySession{}, identity.ForbiddenError{}
	}
	var storedTenant, storedID, organization, recipient, consume, preauth, capability, audience, policy string
	var origin *string
	var issued, expires, preauthExpires, capabilityExpires string
	var digestVersion int64
	var digest, payload []byte
	if err := rows.Scan(&storedTenant, &storedID, &organization, &recipient, &consume, &preauth, &capability,
		&origin, &audience, &policy, &issued, &expires, &preauthExpires, &capabilityExpires, &digestVersion, &digest, &payload); err != nil {
		return session.SSORecoverySession{}, readError(bounded, err)
	}
	if rows.Next() {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil || bounded.Err() != nil {
		return session.SSORecoverySession{}, readError(bounded, err)
	}
	if origin == nil || payload == nil {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	record, err := decodeSSORecoverySession(payload)
	if err != nil {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	s, err := record.Bindings()
	if err != nil || storedTenant != string(tenant) || s.TenantID != tenant || storedID != string(id) || s.SessionID != id {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	if organization != s.OrganizationID || recipient != string(s.RecipientID) || consume != string(s.ConsumeCommandID) ||
		preauth != string(s.PreAuthID) || capability != s.CapabilityID || *origin != s.Origin || audience != s.Audience ||
		policy != strconv.FormatUint(s.PolicyVersion, 10) {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	if issued != s.IssuedAt.UTC().Format(storedTimeLayout) || expires != s.ExpiresAt.UTC().Format(storedTimeLayout) ||
		preauthExpires != s.PreAuthExpiresAt.UTC().Format(storedTimeLayout) || capabilityExpires != s.CapabilityExpiresAt.UTC().Format(storedTimeLayout) ||
		digestVersion != int64(s.Lookup.KeyVersion) || subtle.ConstantTimeCompare(digest, s.Lookup.Sum[:]) != 1 {
		return session.SSORecoverySession{}, identity.UnavailableError{}
	}
	return record, nil
}
