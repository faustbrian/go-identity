package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5/pgxpool"
)

type oauthFirstPasswordOriginReader interface {
	Query(context.Context, string, ...any) (oauthReauthenticationConsumptionRows, error)
}

type firstPasswordLookupPool struct{ pool *pgxpool.Pool }

func (p firstPasswordLookupPool) Query(ctx context.Context, statement string, args ...any) (oauthReauthenticationConsumptionRows, error) {
	return p.pool.Query(ctx, statement, args...)
}

type firstPasswordLookupScope struct {
	tenant  identity.TenantID
	user    identity.UserID
	session string
	proof   auth.ProofID
}

func (v firstPasswordLookupScope) valid() bool {
	_, err := identity.ParseCommandID(string(v.proof))
	return err == nil && rpASCII(string(v.tenant), 1, 128) && rpASCII(string(v.user), 1, 128) && rpASCII(v.session, 1, 128)
}

// LookupFirstPasswordReauthentication observes only original committed OAuth
// first-password evidence scoped by trusted tenant, user and original session
// ID. Session IDs use the native session.SessionSpec string type. Callers must
// derive this scope from authenticated primary session possession, never body
// fields. The returned signed record is detached metadata, not permission.
//
// The selected producer must have retained its original first-password origin.
// Canonical signature, committed callback and authenticated immutable origin
// bindings are checked without current-time expiry or consumption admission.
// Expired or consumed originals remain observable for exact command recovery;
// no evidence, timestamp or session is renewed. The protected native Set alone
// owns current authority, freshness, consumption and exact-retry reconciliation.
// Missing, corrupt or mismatched origins return auth.ErrInvalidProof. Operational
// failures are redacted unavailable/cancellation errors. Calls honor bounded
// caller contexts, borrow the service pool, and perform no writes or provider IO.
func (s *ReauthenticationService) LookupFirstPasswordReauthentication(ctx context.Context, tenant identity.TenantID, user identity.UserID, sessionID string, proofID auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	scope := firstPasswordLookupScope{tenant: tenant, user: user, session: sessionID, proof: proofID}
	if ctx == nil || !scope.valid() {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	if err := identity.CallerCause(ctx); err != nil {
		return auth.SignedReauthenticationRecord{}, err
	}
	if !s.ready() || !s.config.RetainFirstPasswordOrigin {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	reader := firstPasswordLookupPool{s.pool.Raw()}
	record, origin, err := s.readFirstPasswordLookupRecord(ctx, reader, scope)
	if err != nil {
		return auth.SignedReauthenticationRecord{}, err
	}
	retained, err := s.loadFirstPasswordOrigin(ctx, reader, tenant, user, origin, identity.CommandID(proofID))
	if err != nil {
		var forbidden identity.ForbiddenError
		if errors.As(err, &forbidden) || errors.Is(err, auth.ErrInvalidProof) {
			return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
		}
		return auth.SignedReauthenticationRecord{}, reauthenticationReadError(ctx)
	}
	original, err := retained.Input.original()
	if err != nil {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	spec, err := original.Bindings()
	if err != nil || !s.matchesFirstPasswordLookup(scope, origin, record, retained, spec) {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	if err := identity.CallerCause(ctx); err != nil {
		return auth.SignedReauthenticationRecord{}, err
	}
	return record, nil
}

func (s *ReauthenticationService) readFirstPasswordLookupRecord(ctx context.Context, reader oauthFirstPasswordOriginReader, scope firstPasswordLookupScope) (auth.SignedReauthenticationRecord, string, error) {
	if ctx == nil || reader == nil || s == nil || !rpSchemaName(s.config.Schema) || !scope.valid() {
		return auth.SignedReauthenticationRecord{}, "", auth.ErrInvalidProof
	}
	if err := identity.CallerCause(ctx); err != nil {
		return auth.SignedReauthenticationRecord{}, "", err
	}
	command, _ := base64.RawURLEncoding.Strict().DecodeString(string(scope.proof))
	rows, err := reader.Query(ctx, firstPasswordLookupSQL(s.config.Schema), string(scope.proof), string(scope.tenant), string(scope.user), scope.session, command, maximumOAuthReauthenticationRecordBytes)
	if err != nil {
		return auth.SignedReauthenticationRecord{}, "", reauthenticationReadError(ctx)
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil || identity.CallerCause(ctx) != nil {
			return auth.SignedReauthenticationRecord{}, "", reauthenticationReadError(ctx)
		}
		return auth.SignedReauthenticationRecord{}, "", auth.ErrInvalidProof
	}
	var wire []byte
	var origin *string
	var version string
	err = rows.Scan(&wire, &origin, &version)
	defer clear(wire)
	extra := rows.Next()
	if rows.Err() != nil || identity.CallerCause(ctx) != nil {
		return auth.SignedReauthenticationRecord{}, "", reauthenticationReadError(ctx)
	}
	if err != nil || extra || origin == nil || *origin == string(scope.proof) {
		return auth.SignedReauthenticationRecord{}, "", auth.ErrInvalidProof
	}
	if _, err := identity.ParseCommandID(*origin); err != nil {
		return auth.SignedReauthenticationRecord{}, "", auth.ErrInvalidProof
	}
	record, err := decodeOAuthReauthenticationRecord(scope.proof, string(scope.tenant), string(scope.user), wire)
	if err != nil || record.Proof.SessionID != scope.session || version != strconv.FormatUint(record.Proof.SessionVersion, 10) || s.verifyRecord(record) != nil {
		return auth.SignedReauthenticationRecord{}, "", auth.ErrInvalidProof
	}
	return record, *origin, nil
}

func (s *ReauthenticationService) matchesFirstPasswordLookup(scope firstPasswordLookupScope, origin string, record auth.SignedReauthenticationRecord, retained reauthenticationBinding, source session.SessionSpec) bool {
	binding := retained.Input.binding()
	if binding.TenantID != scope.tenant || binding.UserID != scope.user || binding.RecordID != origin || string(binding.CommandID) != origin || retained.CallbackCommandID != identity.CommandID(scope.proof) {
		return false
	}
	proof := record.Proof
	if source.TenantID != scope.tenant || source.UserID != scope.user || source.SessionID != scope.session || proof.SessionID != source.SessionID || proof.SessionVersion != source.Version {
		return false
	}
	credential := retained.Input.Account.Credential.Credential
	if record.CredentialID != string(credential.ID) || record.CredentialVersion != credential.Version || record.CredentialID != string(source.Authentication.CredentialID) || record.CredentialVersion != source.Authentication.CredentialVersion {
		return false
	}
	if record.Issuer != s.config.Issuer || record.Environment != s.config.Environment || proof.Proof.Audience != s.config.Audience || reauthenticatedBeforeStart(proof.Proof.IssuedAt, retained.Input.Started) || proof.Proof.ExpiresAt.After(retained.ExpiresAt) {
		return false
	}
	return true
}

func firstPasswordLookupSQL(schema string) string {
	// proof_id is the native primary key; each join is an existing unique-key
	// point lookup. Consumed state and current time deliberately do not filter
	// original observations needed by exact protected-command reconciliation.
	return `SELECT CASE WHEN octet_length(p.record) BETWEEN 1 AND $6 THEN p.record ELSE ''::bytea END,
 p.origin_transaction_id,t.session_version::text
FROM ` + rpQuotedSchema(schema) + `.reauthentication_records p
JOIN identity.commands c USING(tenant_id,purpose,command_id)
JOIN ` + rpQuotedSchema(schema) + `.transactions t
 ON t.tenant_id=p.tenant_id AND t.transaction_id=p.origin_transaction_id AND t.user_id=p.user_id AND t.session_id=$4
WHERE p.proof_id=$1 AND p.tenant_id=$2 AND p.user_id=$3 AND p.command_id=$5
 AND p.purpose='identity.oauth.reauthenticate' AND c.state='committed'
 AND p.origin_transaction_id IS NOT NULL`
}
