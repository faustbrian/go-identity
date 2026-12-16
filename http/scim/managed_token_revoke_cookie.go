package scimhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

// ManagedConnectionCookieTokenRevoker owns current native cookie/synchronizer
// admission for rate attribution, original command preparation and exact token
// withdrawal or replay. The rate actor grants no credential permission. Calls
// honor cancellation, support concurrency and borrow credentials synchronously.
type ManagedConnectionCookieTokenRevoker interface {
	ConnectionTokenRevokeCookieRateActor(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	PrepareConnectionTokenRevokeCookie(context.Context, scimpostgres.ConnectionTokenRevokePreparationRequest, session.CSRFToken) (identity.Command, error)
	ConnectionTokenRevokeCookie(context.Context, scimpostgres.ConnectionTokenRevokeRequest, session.CSRFToken) (scimpostgres.ConnectionTokenRevokeResult, error)
}

// ManagedTokenRevokeCookieConfig selects only the browser token-revoke profile.
// Use the original ordinary session Cookie and existing shared AdminRate. The
// native Revoker retains fresh org:scim-credentials and same-Work CSRF authority.
// Network and TrustedOrigins are copied; borrowed owners must outlive concurrent
// requests. MaximumDuration is 1ms..30s; earlier request deadlines win.
type ManagedTokenRevokeCookieConfig struct {
	Network         identityhttp.NetworkConfig
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Revoker         ManagedConnectionCookieTokenRevoker
	AdminRate       *organizationhttp.AdminRateLimiter
	MaximumDuration time.Duration
}

// Format redacts runtime composition and credential ownership.
func (ManagedTokenRevokeCookieConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedTokenRevokeCookieConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedTokenRevokeCookieConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedTokenRevokeCookieConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedTokenRevokeCookieFeature selects the browser profile for the existing
// POST /v1/scim/connection-token-revoke operation. It requires the named original
// session cookie, exact HTTPS Origin and stored synchronizer, without accepting
// Authorization or Idempotency-Key. Select this or the bearer profile, not both;
// combine disjoint SCIM operations under the canonical feature ID "scim".
func NewManagedTokenRevokeCookieFeature(c ManagedTokenRevokeCookieConfig) (identityhttp.Feature, error) {
	return NewManagedTokenRevokeCookieFeatureWithMiddleware(c, nil)
}

// NewManagedTokenRevokeCookieFeatureWithMiddleware additionally selects trusted
// synchronous hooks. Hooks cannot replace original cookie/CSRF custody, the
// exact validated token selection or the native prepared command.
func NewManagedTokenRevokeCookieFeatureWithMiddleware(c ManagedTokenRevokeCookieConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Revoker) || !c.AdminRate.Configured() || len(c.Network.TenantHosts) == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	handler, err := newManagedTokenRevokeCookieHandler(c, cookie.Name, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedTokenRevokeOperation, Handler: handler,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: managedTokenRevokeMaximumBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedTokenRevokeCookieWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedTokenRevokeCookieInput struct {
	facts  identityhttp.NetworkFacts
	target scimpostgres.ConnectionTokenRevokePreparationRequest
	csrf   session.CSRFToken
	actor  identity.UserID
}

func newManagedTokenRevokeCookieHandler(c ManagedTokenRevokeCookieConfig, cookie string, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	ingress, err := newManagedBrowserIngress(c.Network, c.TrustedOrigins, cookie, managedTokenRevokeMaximumBytes)
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[managedTokenRevokeCookieInput]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: managedBrowserMutationReject,
		Decode: func(r *http.Request) (in managedTokenRevokeCookieInput, err error) {
			browser, err := ingress.read(r, managedTokenRevokePath, identityhttp.HeaderForbidden)
			if err != nil {
				return in, err
			}
			in.facts, in.target.Authentication = browser.facts, browser.authentication
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](ingress.decoder, r)
			var connectionID, tokenID string
			if err != nil || len(body) != 3 || len(r.Trailer) != 0 ||
				json.Unmarshal(body["connectionID"], &connectionID) != nil ||
				json.Unmarshal(body["tokenID"], &tokenID) != nil ||
				json.Unmarshal(body["expectedVersion"], &in.target.ExpectedVersion) != nil ||
				in.target.ExpectedVersion == 0 || in.target.ExpectedVersion == math.MaxUint64 {
				return in, identityhttp.ErrInvalidInput
			}
			in.target.ConnectionID, err = scim.ParseConnectionID(connectionID)
			if err != nil {
				return in, identityhttp.ErrInvalidInput
			}
			in.target.TokenID, err = scim.ParseTokenID(tokenID)
			if err != nil {
				return in, identityhttp.ErrInvalidInput
			}
			in.csrf, err = ingress.synchronizer(r)
			return in, err
		},
		Authenticate: func(r *http.Request, in managedTokenRevokeCookieInput) (managedTokenRevokeCookieInput, error) {
			var err error
			in.actor, err = c.Revoker.ConnectionTokenRevokeCookieRateActor(r.Context(), in.target.Authentication, in.csrf)
			if err != nil {
				return in, err
			}
			if _, err := identity.ParseSubjectID(string(in.actor)); err != nil {
				return in, identityhttp.ErrUnavailable
			}
			return in, nil
		},
		Admit: func(r *http.Request, in managedTokenRevokeCookieInput) error {
			result, err := c.AdminRate.AdmitSCIMConnectionTokenRevoke(r.Context(), in.facts, in.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return managedReadFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in managedTokenRevokeCookieInput) {
			handleManagedTokenRevokeCookie(w, r, c.Revoker, in)
		},
	})
}

func handleManagedTokenRevokeCookie(w http.ResponseWriter, r *http.Request, revoker ManagedConnectionCookieTokenRevoker, in managedTokenRevokeCookieInput) {
	ctx := r.Context()
	if ctx.Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	command, err := revoker.PrepareConnectionTokenRevokeCookie(ctx, in.target, in.csrf)
	if err != nil {
		managedBrowserMutationReject(w, r, err)
		return
	}
	if command == (identity.Command{}) || ctx.Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	result, err := revoker.ConnectionTokenRevokeCookie(ctx, scimpostgres.ConnectionTokenRevokeRequest{
		Authentication: in.target.Authentication, ConnectionID: in.target.ConnectionID,
		ExpectedVersion: in.target.ExpectedVersion, TokenID: in.target.TokenID, Command: command,
	}, in.csrf)
	if err != nil {
		managedBrowserMutationReject(w, r, err)
		return
	}
	if result.Propagation != scim.Revoked || ctx.Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	managedReadWrite(w, http.StatusOK, []byte(`{"propagation":"revoked"}`))
}
