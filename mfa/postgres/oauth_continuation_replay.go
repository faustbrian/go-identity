package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// OAuthContinuationReplay is what a replayed OAuth MFA challenge reports
// without its bearer: the continuation, its expiry and the methods sealed into
// its scope when the challenge committed.
type OAuthContinuationReplay struct {
	ContinuationID identity.CommandID
	ExpiresAt      time.Time
	Methods        []string
}

// ReadOAuthContinuationReplay reads the continuation an OAuth signin's
// committed MFA challenge created, decoding the methods sealed into its
// original scope rather than the service's current selection, so a replay
// never advertises a method the continuation cannot complete. A missing row is
// ForbiddenError; a failed read is UnavailableError or the caller's cause. The
// borrowed pool and 1ms..5s duration bound the read; nothing is changed.
func ReadOAuthContinuationReplay(ctx context.Context, pool *database.Pool, tenant identity.TenantID, signin identity.CommandID, maximumDuration time.Duration) (OAuthContinuationReplay, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || maximumDuration < time.Millisecond || maximumDuration > 5*time.Second {
		return OAuthContinuationReplay{}, invalidAuthority()
	}
	origin, err := base64.RawURLEncoding.Strict().DecodeString(string(signin))
	if err != nil || len(origin) != 16 {
		return OAuthContinuationReplay{}, invalidAuthority()
	}
	ctx, stop := context.WithTimeout(ctx, maximumDuration)
	defer stop()
	var id, version string
	var wire, digestBytes []byte
	var state int16
	var remaining int32
	var expires time.Time
	err = pool.Raw().QueryRow(ctx, `SELECT continuation_id,expires_at,original_scope,scope_digest,state,version::text,attempts_remaining FROM identity_mfa.continuations WHERE tenant_id=$1 AND origin_purpose=$2 AND origin_command_id=$3`, string(tenant), oauthSigninPurpose, origin).Scan(&id, &expires, &wire, &digestBytes, &state, &version, &remaining)
	defer clear(wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return OAuthContinuationReplay{}, identity.ForbiddenError{}
	}
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return OAuthContinuationReplay{}, cause
		}
		return OAuthContinuationReplay{}, identity.UnavailableError{}
	}
	v, err := strconv.ParseUint(version, 10, 64)
	if err != nil || len(digestBytes) != 32 || remaining < 0 {
		return OAuthContinuationReplay{}, identity.ForbiddenError{}
	}
	var digest [32]byte
	copy(digest[:], digestBytes)
	continuation, err := decodeContinuationScope(wire, digest, mfa.ContinuationState(state), v, uint32(remaining))
	if err != nil {
		return OAuthContinuationReplay{}, identity.ForbiddenError{}
	}
	scope, err := continuation.Bindings()
	if err != nil || scope.OAuthCommandID != signin || scope.TenantID != tenant || string(scope.ID) != id {
		return OAuthContinuationReplay{}, identity.ForbiddenError{}
	}
	return OAuthContinuationReplay{ContinuationID: identity.CommandID(id), ExpiresAt: expires.UTC(), Methods: slices.Clone(scope.AllowedMethods)}, nil
}
