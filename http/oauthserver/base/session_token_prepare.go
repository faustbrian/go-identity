package oauthserverbase

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const (
	sessionTokenPrepareOperation = "identity.oauth-server.session-token-prepare"
	sessionTokenPreparePath      = "/v1/oauth-server/session-token-prepare"
)

// SessionTokenPrepareFeatureConfig selects private proof preparation. Borrowed
// owners and timing constraints match SessionTokenFeatureConfig. Prepare must
// synchronously call the native owner that checks the original session,
// synchronizer, current consent and configured client, scope and resource.
// The HTTP admission read supplies the actor for rate limiting only.
type SessionTokenPrepareFeatureConfig struct {
	Sessions        *session.SessionService
	Rate            *identityhttp.KeyedSecretRateLimiter
	Network         identityhttp.NetworkConfig
	SessionCookie   session.CookiePolicy
	Origin          identityhttp.Origin
	Now             func() time.Time
	MaximumDuration time.Duration
	Prepare         func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error)
}

func (SessionTokenPrepareFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.SessionTokenPrepareFeatureConfig(redacted)")
}
func (SessionTokenPrepareFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenPrepareFeatureConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenPrepareFeatureConfig) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.SessionTokenPrepareFeatureConfig(redacted)")
}

// SessionTokenPrepareHTTPInput borrows the original cookie credential,
// synchronizer and request key for one native call. NetworkFacts alone select
// tenant and client IP. The caller cannot select a client, subject or policy.
type SessionTokenPrepareHTTPInput struct {
	TenantID       identity.TenantID
	ClientIP       netip.Addr
	Origin         identityhttp.Origin
	Bearer         authentication.BearerCredential
	CSRF           session.CSRFToken
	IdempotencyKey identity.IdempotencyKey
}

func (SessionTokenPrepareHTTPInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.SessionTokenPrepareHTTPInput(redacted)")
}
func (SessionTokenPrepareHTTPInput) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenPrepareHTTPInput) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenPrepareHTTPInput) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.SessionTokenPrepareHTTPInput(redacted)")
}

// SessionTokenPrepareHTTPResult transfers proof custody to HTTP only for the
// original, freshly acknowledged commitment. HTTP discards all unused proof
// bytes. Replayed and unknown outcomes carry completion metadata alone.
type SessionTokenPrepareHTTPResult struct {
	Proof      capability.Proof
	GrantID    string
	ExpiresAt  time.Time
	Completion oauth.Completion
}

func (SessionTokenPrepareHTTPResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.SessionTokenPrepareHTTPResult(redacted)")
}
func (SessionTokenPrepareHTTPResult) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenPrepareHTTPResult) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}
func (SessionTokenPrepareHTTPResult) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.SessionTokenPrepareHTTPResult(redacted)")
}

type sessionTokenPrepareCall func(context.Context, SessionTokenPrepareHTTPInput) (SessionTokenPrepareHTTPResult, error)

// NewSessionTokenPrepareFeature contributes the exact HTTPS proof preparation
// POST. Its empty JSON object has no selectors; the original session cookie,
// synchronizer and request key are required. No JWT, standard OAuth grant or
// endpoint discovery is enabled. Compose it with the native preparation
// owner; HTTP does not authorize or consume an exchange proof.
func NewSessionTokenPrepareFeature(ctx context.Context, c SessionTokenPrepareFeatureConfig) (identityhttp.Feature, error) {
	if c.Prepare == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newPrivateSessionFeature(ctx, SessionTokenFeatureConfig{
		Sessions: c.Sessions, Rate: c.Rate, Network: c.Network, SessionCookie: c.SessionCookie,
		Origin: c.Origin, Now: c.Now, MaximumDuration: c.MaximumDuration,
	}, c.Prepare)
}

type sessionTokenPreparedResponse struct {
	Completion     *sessionTokenCompletion `json:"completion"`
	Proof          json.RawMessage         `json:"proof"`
	ProofCommandID identity.CommandID      `json:"proof_command_id"`
	GrantID        string                  `json:"grant_id"`
	ExpiresAt      time.Time               `json:"expires_at"`
}

func handleSessionTokenPrepare(w http.ResponseWriter, r *http.Request, s sessionTokenState, now func() time.Time, prepare sessionTokenPrepareCall) {
	in := s.input
	out, err := prepare(r.Context(), SessionTokenPrepareHTTPInput{
		TenantID: in.TenantID, ClientIP: in.ClientIP, Origin: in.Origin,
		Bearer: in.Bearer, CSRF: in.CSRF, IdempotencyKey: in.IdempotencyKey,
	})
	defer func() {
		_ = out.Proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	}()
	completion, committed := acknowledgePrivateSessionResult(w, r, out.Completion, err)
	if !committed {
		return
	}
	unavailable := func() {
		sessionTokenWrite(w, 503, sessionTokenResponse{Completion: completion, Error: "unavailable"})
	}
	if out.Completion.Replayed {
		if out.Proof != (capability.Proof{}) || out.GrantID != "" || !out.ExpiresAt.IsZero() {
			unavailable()
			return
		}
		sessionTokenWrite(w, 200, sessionTokenResponse{Completion: completion})
		return
	}
	if _, err := identity.ParseSubjectID(out.GrantID); err != nil || !sessionTokenPrepareDeliveryCurrent(r.Context(), s, out.ExpiresAt, now()) {
		unavailable()
		return
	}
	var body []byte
	err = out.Proof.Transfer(r.Context(), func(_ context.Context, proof []byte) error {
		if !canonicalPrivateSessionProof(proof) {
			return identityhttp.ErrUnavailable
		}
		quoted := make([]byte, len(proof)+2)
		quoted[0], quoted[len(quoted)-1] = '"', '"'
		copy(quoted[1:], proof)
		defer clear(quoted)
		var encodeErr error
		body, encodeErr = json.Marshal(sessionTokenPreparedResponse{
			Completion: completion, Proof: quoted, ProofCommandID: out.Completion.CommandID,
			GrantID: out.GrantID, ExpiresAt: out.ExpiresAt,
		})
		return encodeErr
	})
	defer clear(body)
	if err != nil || len(body) == 0 || len(body) > maximumSessionTokenResponse ||
		!sessionTokenPrepareDeliveryCurrent(r.Context(), s, out.ExpiresAt, now()) {
		unavailable()
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func sessionTokenPrepareDeliveryCurrent(ctx context.Context, s sessionTokenState, expiry, now time.Time) bool {
	return ctx.Err() == nil && !now.IsZero() && s.observed.ValidateAt(now) == nil &&
		expiry.Location() == time.UTC && expiry.Nanosecond() == 0 &&
		now.Before(expiry) && expiry.Sub(now) <= time.Minute
}
