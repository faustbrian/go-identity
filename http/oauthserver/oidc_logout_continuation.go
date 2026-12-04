package oauthserverhttp

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const (
	logoutContinuationLifetime = 2 * time.Minute
	logoutMaximumRPInput       = 8192
	logoutMaximumContinuation  = 16384
	logoutContinuationStamp    = 8
)

// The envelope transports only the original RP parameters between browser
// steps. It does not contain a session credential, synchronizer, verification
// result or permission to log out. Native EndSession alone grants that effect.
type logoutContinuation struct {
	secrets     *envelope.Service
	key, issuer string
}

type logoutContinuationInput struct {
	oidc.EndSessionParameters
	stateSupplied bool
}

func parseLogoutContinuationInput(raw string) (logoutContinuationInput, error) {
	parameters, err := oidc.ParseEndSessionQuery(raw)
	if err != nil {
		return logoutContinuationInput{}, identityhttp.ErrInvalidInput
	}
	// RP-Initiated Logout §2 requires echoing a supplied state, even when
	// empty. The native operation owns its value, not query-field presence.
	supplied := parameters.State != ""
	if !supplied {
		fields, err := url.ParseQuery(raw)
		if err != nil {
			return logoutContinuationInput{}, identityhttp.ErrInvalidInput
		}
		supplied = fields.Has("state")
	}
	return logoutContinuationInput{EndSessionParameters: parameters, stateSupplied: supplied}, nil
}

func (c logoutContinuation) seal(ctx context.Context, tenant, raw string, now time.Time) (string, error) {
	if ctx == nil || c.secrets == nil || c.key == "" || len(raw) > logoutMaximumRPInput || now.UnixNano() <= 0 {
		return "", identityhttp.ErrInvalidInput
	}
	if _, err := oidc.ParseEndSessionQuery(raw); err != nil {
		return "", identityhttp.ErrInvalidInput
	}
	scope, err := c.scope(tenant)
	if err != nil {
		return "", err
	}
	plaintext := make([]byte, logoutContinuationStamp+len(raw))
	defer clear(plaintext)
	binary.BigEndian.PutUint64(plaintext, uint64(now.UnixNano()))
	copy(plaintext[logoutContinuationStamp:], raw)
	sealed, err := c.secrets.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plaintext, KeyReference: c.key, Context: scope})
	if err != nil || ctx.Err() != nil {
		return "", identityhttp.ErrUnavailable
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || base64.RawURLEncoding.EncodedLen(len(wire)) > logoutMaximumContinuation {
		return "", identityhttp.ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(wire), nil
}

func (c logoutContinuation) open(ctx context.Context, tenant, continuation string, now time.Time) (logoutContinuationInput, error) {
	var zero logoutContinuationInput
	if ctx == nil || c.secrets == nil || len(continuation) == 0 || len(continuation) > logoutMaximumContinuation {
		return zero, identityhttp.ErrInvalidInput
	}
	scope, err := c.scope(tenant)
	if err != nil {
		return zero, err
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(continuation)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	plaintext, err := c.secrets.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: scope})
	defer clear(plaintext)
	if err != nil || ctx.Err() != nil || len(plaintext) <= logoutContinuationStamp || len(plaintext) > logoutContinuationStamp+logoutMaximumRPInput {
		return zero, identityhttp.ErrInvalidInput
	}
	started := time.Unix(0, int64(binary.BigEndian.Uint64(plaintext)))
	if started.UnixNano() <= 0 || now.Before(started) || !now.Before(started.Add(logoutContinuationLifetime)) {
		return zero, identityhttp.ErrInvalidInput
	}
	return parseLogoutContinuationInput(string(plaintext[logoutContinuationStamp:]))
}

func (c logoutContinuation) scope(tenant string) (envelope.Context, error) {
	if tenant == "" || c.issuer == "" {
		return envelope.Context{}, identityhttp.ErrInvalidInput
	}
	scope, err := envelope.NewContext(map[string]string{"purpose": "oidc-rp-logout-continuation-v1", "issuer": c.issuer, "tenant": tenant})
	if err != nil {
		return envelope.Context{}, identityhttp.ErrInvalidInput
	}
	return scope, nil
}
