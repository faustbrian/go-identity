package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The caller already holds the exact native proof row and supplies its immutable
// origin pointer, not a caller-selected transaction. This read borrows that same
// Work and preserves the original binding through the protected commit. It does
// not admit current session, credential, provider, link or MFA authority, consume
// a proof, release PKCE, or contact a provider.
func (s *ReauthenticationService) loadFirstPasswordOrigin(ctx context.Context, w oauthFirstPasswordOriginReader, tenant identity.TenantID, user identity.UserID, origin string, callback identity.CommandID) (reauthenticationBinding, error) {
	if ctx == nil || w == nil || !s.ready() || s.envelopes == nil || s.verifiers == nil || !rpSchemaName(s.config.Schema) || tenant == "" || user == "" {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(origin); err != nil {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(callback)); err != nil || string(callback) == origin {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return reauthenticationBinding{}, err
	}

	rows, err := w.Query(ctx, firstPasswordOriginSQL(s.config.Schema), string(tenant), origin, string(user), 65536)
	if err != nil {
		return reauthenticationBinding{}, err
	}
	if !rows.Next() {
		rowErr := rows.Err()
		rows.Close()
		if rowErr != nil {
			return reauthenticationBinding{}, rowErr
		}
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	var provider, sessionID, sessionVersion, providerVersion, issuer, clientID, redirect string
	var stateVersion, pkceVersion string
	var originCommand, digest, commitment, wire []byte
	var issued, expires time.Time
	scanErr := rows.Scan(&provider, &digest, &wire, &issued, &expires, &originCommand,
		&sessionID, &sessionVersion, &providerVersion, &issuer, &clientID, &redirect,
		&stateVersion, &pkceVersion, &commitment)
	defer clear(wire)
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if rowErr != nil {
		return reauthenticationBinding{}, rowErr
	}
	if scanErr != nil || extra {
		return reauthenticationBinding{}, identity.UnavailableError{}
	}
	if len(digest) != 32 || len(wire) == 0 || len(wire) > 65536 {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	configured := s.providers[provider]
	if configured == nil {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	var stateDigest [32]byte
	copy(stateDigest[:], digest)
	aad, err := s.bindingAAD(tenant, configured.Profile(), origin, stateDigest, "binding")
	if err != nil {
		return reauthenticationBinding{}, err
	}
	var stored reauthenticationStoredTransaction
	if err := s.open(ctx, aad, wire, 65536, &stored); err != nil {
		return reauthenticationBinding{}, err
	}
	v := stored.Binding
	if err := s.validateBinding(v); err != nil {
		return reauthenticationBinding{}, err
	}
	b := v.Input.binding()
	if b.TenantID != tenant || b.UserID != user || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(user) || b.RecordID != origin || string(b.CommandID) != origin || v.CallbackCommandID != callback {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if v.StateDigest != stateDigest || !v.IssuedAt.Equal(issued) || !v.ExpiresAt.Equal(expires) {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	original, err := v.Input.original()
	if err != nil {
		return reauthenticationBinding{}, err
	}
	spec, err := original.Bindings()
	if err != nil {
		return reauthenticationBinding{}, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	// Match the complete immutable row tuple also fenced by requireTransaction;
	// authenticated ciphertext alone cannot conceal changed plaintext metadata.
	if !bytes.Equal(originCommand, id) || sessionID != spec.SessionID || sessionVersion != strconv.FormatUint(spec.Version, 10) {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if provider != v.Input.Provider.ID || providerVersion != strconv.FormatUint(v.Input.Provider.Version, 10) || issuer != v.Input.Provider.Issuer || clientID != v.Input.Provider.ClientID || redirect != v.Input.Provider.RedirectURI {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if stateVersion != strconv.FormatUint(uint64(v.StateKeyVersion), 10) || pkceVersion != strconv.FormatUint(uint64(v.PKCEKeyVersion), 10) || !bytes.Equal(commitment, v.PKCECommitment[:]) {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	plan := kernel.CapabilityPlan(stored.State)
	if plan.Purpose != kernel.OAuthReauthenticationCallbackPurpose || plan.MaxUses != 1 || plan.ProofFingerprint == ([32]byte{}) || plan.ReplayDigest == ([32]byte{}) || plan.ReplayKeyVersion != v.ReplayKeyVersion || !plan.ExpiresAt.Equal(v.ExpiresAt) {
		return reauthenticationBinding{}, identity.ForbiddenError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return reauthenticationBinding{}, err
	}
	return v, nil
}

func firstPasswordOriginSQL(schema string) string {
	// The native RP primary key bounds this to one row. SHARE retains binding
	// metadata against erasure/deletion until the caller's existing Work ends.
	return `SELECT provider_id,state_digest,
 CASE WHEN octet_length(binding_ciphertext) BETWEEN 1 AND $4 THEN binding_ciphertext ELSE ''::bytea END,
 issued_at,expires_at,origin_command_id,session_id,session_version::text,
 configuration_version::text,issuer,client_id,redirect_uri,state_key_version::text,
 pkce_key_version::text,pkce_commitment
FROM ` + rpQuotedSchema(schema) + `.transactions
WHERE tenant_id=$1 AND transaction_id=$2 AND user_id=$3
 AND operation='identity.oauth.reauthentication-start' AND version=2 AND preauth_id IS NULL
 AND response_mode='query' AND secrets_erased_at IS NOT NULL
 AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL
FOR SHARE`
}
