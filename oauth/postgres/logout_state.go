package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const logoutBindingWireLimit = 65536
const logoutBindingPlainLimit = 16 << 10
const logoutMaximumLifetime = 10 * time.Minute

// Only immutable columns from the exact tenant/key/digest lookup select AAD.
// The callback supplies no user, provider or other authority selector.
type logoutRow struct {
	TenantID        identity.TenantID
	StartCommandID  identity.CommandID
	StateKeyVersion uint32
	StateDigest     [sha256.Size]byte
	CallbackOrigin  string
	IssuedAt        time.Time
	ExpiresAt       time.Time
}

// logoutBinding is the sealed start-time custody the completion derives every
// outcome from. It never contains the raw browser state.
type logoutBinding struct {
	UserID              identity.UserID
	SessionID           string
	SessionVersion      uint64
	CompletionCommandID identity.CommandID
	Profile             oauth.ProviderProfile
	CallbackURI         string
	FinalRedirect       string
}

// logoutStateDigest keys the raw logout state into its own domain, so an RP
// sign-in or link state is unusable as logout custody even when the same
// deployment retains those lookup keys.
func logoutStateDigest(tenant identity.TenantID, key [32]byte, state string) [sha256.Size]byte {
	var digest [sha256.Size]byte
	if !providerScopeID(string(tenant)) || key == ([32]byte{}) || !canonicalLogoutState(state) {
		return digest
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("golib.identity.oauth.rp-logout.state.v1\x00"))
	_, _ = mac.Write([]byte(tenant))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(state))
	mac.Sum(digest[:0])
	return digest
}

// canonicalLogoutState accepts the unpadded base64url encoding of exactly 32
// bytes, the form OIDCLogout requires.
func canonicalLogoutState(state string) bool {
	if len(state) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(state)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == state
}

func providerScopeID(s string) bool {
	return len(s) > 0 && len(s) <= 128
}

// logoutTime bounds the UTC year, because the row frame encodes its times
// in UTC.
func logoutTime(t time.Time) bool {
	return t.Unix() > 0 && t.UTC().Year() <= 9999 && t.Nanosecond()%1000 == 0
}

func (r logoutRow) aad() (envelope.Context, error) {
	_, err := identity.ParseCommandID(string(r.StartCommandID))
	if err != nil || !providerScopeID(string(r.TenantID)) || r.StateKeyVersion == 0 || r.StateDigest == ([32]byte{}) || r.CallbackOrigin == "" || len(r.CallbackOrigin) > 1024 ||
		!logoutTime(r.IssuedAt) || !logoutTime(r.ExpiresAt) || !r.ExpiresAt.After(r.IssuedAt) || r.ExpiresAt.After(r.IssuedAt.Add(logoutMaximumLifetime)) {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	r.IssuedAt, r.ExpiresAt = r.IssuedAt.UTC(), r.ExpiresAt.UTC()
	frame, err := json.Marshal(r)
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-rp-logout-binding-v1", "row": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (b logoutBinding) valid(r logoutRow) bool {
	_, err := identity.ParseCommandID(string(b.CompletionCommandID))
	if err != nil || b.CompletionCommandID == r.StartCommandID || !providerScopeID(string(b.UserID)) || !providerScopeID(b.SessionID) ||
		b.SessionVersion == 0 || b.SessionVersion == ^uint64(0) || b.Profile.ValidateQueryCallback() != nil || b.Profile.EndSessionEndpoint == "" ||
		!slices.Contains(b.Profile.PostLogoutRedirectURIs, b.CallbackURI) || !strings.HasPrefix(b.CallbackURI, r.CallbackOrigin+"/") {
		return false
	}
	if b.FinalRedirect == "" {
		return true
	}
	_, err = oauth.NewValidatedCallbackURL(b.FinalRedirect, []string{b.FinalRedirect})
	return err == nil
}

// logoutEnvelope seals and opens bindings with the service's envelope keys.
type logoutEnvelope struct {
	service    *envelope.Service
	currentKey string
}

func (c logoutEnvelope) sealFrame(ctx context.Context, aad envelope.Context, frame []byte, limit int) ([]byte, error) {
	if ctx == nil || c.service == nil || c.currentKey == "" {
		return nil, identity.InvalidInputError{Field: "oauth_logout_envelope"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	sealed, err := c.service.Encrypt(ctx, envelope.EncryptRequest{Plaintext: frame, KeyReference: c.currentKey, Context: aad})
	if err != nil {
		return nil, contextOr(ctx, identity.UnavailableError{})
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) == 0 || len(wire) > limit {
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (c logoutEnvelope) openFrame(ctx context.Context, aad envelope.Context, wire []byte, wireLimit, plainLimit int) ([]byte, error) {
	if ctx == nil || c.service == nil {
		return nil, identity.InvalidInputError{Field: "oauth_logout_envelope"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if len(wire) == 0 || len(wire) > wireLimit {
		return nil, identity.ForbiddenError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	frame, err := c.service.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return nil, contextOr(ctx, identity.ForbiddenError{})
	}
	if len(frame) > plainLimit {
		clear(frame)
		return nil, identity.ForbiddenError{}
	}
	return frame, nil
}

func (c logoutEnvelope) seal(ctx context.Context, row logoutRow, binding logoutBinding) ([]byte, error) {
	aad, err := row.aad()
	if err != nil || !binding.valid(row) {
		return nil, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(binding)
	defer clear(frame)
	if err != nil || len(frame) > logoutBindingPlainLimit {
		return nil, identity.UnavailableError{}
	}
	return c.sealFrame(ctx, aad, frame, logoutBindingWireLimit)
}

func (c logoutEnvelope) open(ctx context.Context, row logoutRow, wire []byte) (logoutBinding, error) {
	aad, err := row.aad()
	if err != nil {
		return logoutBinding{}, identity.ForbiddenError{}
	}
	frame, err := c.openFrame(ctx, aad, wire, logoutBindingWireLimit, logoutBindingPlainLimit)
	if err != nil {
		return logoutBinding{}, err
	}
	defer clear(frame)
	var binding logoutBinding
	if json.Unmarshal(frame, &binding) != nil || !binding.valid(row) {
		return logoutBinding{}, identity.ForbiddenError{}
	}
	canonical, err := json.Marshal(binding)
	defer clear(canonical)
	if err != nil || !bytes.Equal(frame, canonical) {
		return logoutBinding{}, identity.ForbiddenError{}
	}
	return binding, nil
}

func contextOr(ctx context.Context, fallback error) error {
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	return fallback
}
