package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

// UnlinkProviderRevocationState is the detached provider attempt's state, not
// the local account or a claim about unrelated provider credentials.
type UnlinkProviderRevocationState string

const (
	UnlinkProviderRevocationNone         UnlinkProviderRevocationState = "none"
	UnlinkProviderRevocationPending      UnlinkProviderRevocationState = "pending"
	UnlinkProviderRevocationInvoking     UnlinkProviderRevocationState = "invoking"
	UnlinkProviderRevocationAcknowledged UnlinkProviderRevocationState = "acknowledged"
	UnlinkProviderRevocationRefused      UnlinkProviderRevocationState = "refused"
	UnlinkProviderRevocationUnknown      UnlinkProviderRevocationState = "unknown"
	UnlinkProviderRevocationNotSent      UnlinkProviderRevocationState = "not_sent"
)

// UnlinkProviderRevocationConfig selects immutable same-origin RFC 7009
// endpoints by already configured OAuth2 provider ID. Neither clients nor
// event producers supply endpoints. MaximumAttempt is a 1ms..30s bound.
type UnlinkProviderRevocationConfig struct {
	Endpoints      map[string]string
	MaximumAttempt time.Duration
}

func (UnlinkProviderRevocationConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UnlinkProviderRevocationConfig(redacted)"))
}

func (UnlinkProviderRevocationConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_unlink_revocation_configuration"}
}

func (c UnlinkProviderRevocationConfig) MarshalText() ([]byte, error) { return c.MarshalJSON() }

type unlinkProviderRevocation struct {
	providers map[string]*oauth.OAuth2RefreshRevocationProvider
	profiles  map[string][32]byte
	window    time.Duration
	profile   [32]byte
}

// WithProviderRevocation returns an independent service profile without
// changing the original service or starting a relay. Install the selected
// detached custody migration before use. The original, borrowed providers
// must remain open; the caller dispatches the existing unlink lifecycle event.
func (s *UnlinkService) WithProviderRevocation(c UnlinkProviderRevocationConfig) (*UnlinkService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_unlink_revocation_configuration"}
	if s == nil || s.link == nil || s.link.config == nil || s.revocation != nil || len(c.Endpoints) == 0 || len(c.Endpoints) > 64 || c.MaximumAttempt < time.Millisecond || c.MaximumAttempt > 30*time.Second {
		return nil, invalid
	}
	selected := &unlinkProviderRevocation{
		providers: make(map[string]*oauth.OAuth2RefreshRevocationProvider, len(c.Endpoints)),
		profiles:  make(map[string][32]byte, len(c.Endpoints)), window: c.MaximumAttempt,
	}
	for _, configured := range s.link.config().Providers {
		id := configured.ID()
		endpoint, exists := c.Endpoints[id]
		if !exists {
			continue
		}
		provider, ok := configured.(*oauth.OAuth2UserInfoProvider)
		if !ok {
			return nil, invalid
		}
		revoker, err := oauth.NewOAuth2RefreshRevocationProvider(provider, endpoint)
		if err != nil {
			return nil, invalid
		}
		wire, err := json.Marshal(struct {
			Format, Endpoint string
			Profile          oauth.ProviderProfile
		}{"identity-social-unlink-revoke-v1", endpoint, configured.Profile()})
		if err != nil {
			return nil, invalid
		}
		selected.providers[id], selected.profiles[id] = revoker, sha256.Sum256(wire)
	}
	if len(selected.providers) != len(c.Endpoints) {
		return nil, invalid
	}
	encoded, err := json.Marshal(selected.profiles)
	if err != nil {
		return nil, invalid
	}
	selected.profile = sha256.Sum256(encoded)
	next := *s
	next.revocation = selected
	return &next, nil
}

func (s *UnlinkService) bindUnlinkRevocationProfile(b identity.CommandBinding, revokeProvider bool) identity.CommandBinding {
	if revokeProvider {
		// For the new deferred path the original audit correlation also commits
		// the immutable profile. The kernel already retains it in the command
		// fingerprint before any preparation starts. Keep old local bindings as-is.
		digest := sha256.New()
		_, _ = digest.Write([]byte("identity-unlink-revocation-correlation-v1\x00"))
		_, _ = digest.Write(s.revocation.profile[:])
		_, _ = digest.Write([]byte(b.CorrelationID))
		b.CorrelationID = base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
	}
	return b
}

// ConsumeProviderUnlink handles one original committed unlink lifecycle event.
// Dispatch it alongside other consumers of that event, not instead of them.
// A local-only event is a no-op. A duplicate never sends a second request.
// An acknowledged provider response concerns the submitted refresh token,
// not the caller's session or any successor or other provider credentials.
func (s *UnlinkService) ConsumeProviderUnlink(ctx context.Context, event outbox.Envelope) (UnlinkProviderRevocationState, error) {
	if ctx == nil || s == nil || s.link == nil || s.revocation == nil {
		return UnlinkProviderRevocationNone, identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	scope, err := s.providerUnlinkEventScope(ctx, event)
	if err != nil {
		return UnlinkProviderRevocationNone, err
	}
	claim, err := claimUnlinkRevocation(ctx, s.link, scope, s.revocation.window)
	if err != nil || !claim.Claimed {
		if err == nil && claim.State == UnlinkProviderRevocationInvoking {
			err = identity.InProgressError{CommandID: scope.CommandID, RetryAfter: time.Second}
		}
		return claim.State, err
	}
	defer clear(claim.Prepared.Ciphertext)
	work, cancel := context.WithDeadline(ctx, claim.Until)
	outcome := s.revokeOriginalRefreshToken(work, claim)
	cancel()
	// Settlement is local only. Preserve an observed provider result even if
	// the caller canceled after send; no new provider call is started here.
	settlement, stop := context.WithTimeout(context.WithoutCancel(ctx), s.link.config().MaximumDuration)
	defer stop()
	if err := settleUnlinkRevocation(settlement, s.link, scope, claim, outcome); err != nil {
		return UnlinkProviderRevocationUnknown, err
	}
	return outcome, nil
}

// ObserveProviderUnlink reads the original event's durable provider outcome.
// It opens no detached ciphertext and cannot claim or resend an attempt.
func (s *UnlinkService) ObserveProviderUnlink(ctx context.Context, event outbox.Envelope) (UnlinkProviderRevocationState, error) {
	if ctx == nil || s == nil || s.link == nil || s.revocation == nil {
		return UnlinkProviderRevocationNone, identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	scope, err := s.providerUnlinkEventScope(ctx, event)
	if err != nil {
		return UnlinkProviderRevocationNone, err
	}
	return readUnlinkRevocationState(ctx, s.link, scope)
}

// ExpireProviderUnlinkRevocations clears expired detached ciphertext in one
// bounded scheduled tenant batch. It performs no provider calls and never
// turns an expired invocation into a successful external result.
func (s *LinkService) ExpireProviderUnlinkRevocations(ctx context.Context, tenant identity.TenantID, limit int) (int64, error) {
	if s == nil {
		return 0, identity.InvalidInputError{Field: "oauth_unlink_revocation"}
	}
	return expireUnlinkRevocations(ctx, s, tenant, limit)
}

func (s *UnlinkService) revokeOriginalRefreshToken(ctx context.Context, claim unlinkRevocationClaim) UnlinkProviderRevocationState {
	id := claim.Prepared.Binding.ProviderID
	revoker := s.revocation.providers[id]
	if revoker == nil || claim.Configuration == ([32]byte{}) || s.revocation.profiles[id] != claim.Configuration {
		return UnlinkProviderRevocationNotSent
	}
	token, err := s.link.openStoredProviderRefresh(ctx, claim.Prepared)
	if err != nil {
		return UnlinkProviderRevocationNotSent
	}
	defer token.Destroy()
	err = revoker.Revoke(ctx, token)
	if err == nil {
		return UnlinkProviderRevocationAcknowledged
	}
	if result, ok := errors.AsType[*oauth.Error](err); ok {
		switch result.Kind() {
		case oauth.Refused:
			return UnlinkProviderRevocationRefused
		case oauth.InvalidInput, oauth.Unavailable:
			return UnlinkProviderRevocationNotSent
		}
	}
	return UnlinkProviderRevocationUnknown
}
