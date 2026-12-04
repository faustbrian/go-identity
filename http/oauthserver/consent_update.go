package oauthserverhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const (
	consentUpdateOperation = "identity.oauth-server.consent-update"
	consentUpdatePath      = "/v1/oauth-server/consent-update"
)

// ConsentUpdater is the native own-consent narrowing operation. It owns strict
// subset validation, current authority, and original request-key recovery.
type ConsentUpdater interface {
	ConsentUpdate(context.Context, oauth.ConsentUpdateRequest) (oauth.ConsentUpdateResult, error)
}

// ConsentUpdateConfig selects the exact HTTPS issuer tenant and its existing
// cookie, primary session service, and shared secret rate limiter. Native
// uses the same primary session authority. Dependencies and the trusted
// clock are borrowed, concurrency-safe and must outlive the handler.
// MaximumDuration is 1ms..30s and never extends an earlier deadline.
type ConsentUpdateConfig struct {
	Native          ConsentUpdater
	Sessions        *session.SessionService
	SessionCookie   session.CookiePolicy
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	TenantID        identity.TenantID
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

func (ConsentUpdateConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ConsentUpdateConfig(redacted)"))
}

func (ConsentUpdateConfig) MarshalJSON() ([]byte, error) { return nil, oauth.ErrInvalidRequest }
func (ConsentUpdateConfig) MarshalText() ([]byte, error) { return nil, oauth.ErrInvalidRequest }

// NewConsentUpdateOperation constructs the optional canonical keyed POST for
// the issuer's single oauth-server contribution. Client/resource and both
// versions are exact preconditions, not editable fields. It performs no IO
// and selects no route by itself.
func NewConsentUpdateOperation(c ConsentUpdateConfig) (identityhttp.OperationDescriptor, error) {
	return newConsentMutationOperation(consentMutationConfig{
		updater: c.Native, Sessions: c.Sessions, SessionCookie: c.SessionCookie,
		Network: c.Network, Origin: c.Origin, TenantID: c.TenantID,
		Rate: c.Rate, Now: c.Now, MaximumDuration: c.MaximumDuration,
	})
}

func decodeConsentUpdate(fields map[string]json.RawMessage, command oauth.ConsentCommand, key identity.IdempotencyKey) (oauth.ConsentUpdateRequest, error) {
	request := oauth.ConsentUpdateRequest{Consent: command, RequestKey: key}
	if json.Unmarshal(fields["clientID"], &request.ClientID) != nil ||
		json.Unmarshal(fields["clientVersion"], &request.ClientVersion) != nil ||
		json.Unmarshal(fields["resource"], &request.Resource) != nil ||
		json.Unmarshal(fields["scopes"], &request.Scopes) != nil {
		return oauth.ConsentUpdateRequest{}, oauth.ErrInvalidRequest
	}
	return request.Validated()
}
