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
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const (
	managedRotationPath         = "/v1/scim/connection-rotate"
	managedRotationMaximumBytes = 4096
)

// ManagedConnectionCookieRotator owns native cookie/synchronizer custody,
// original command preparation and atomic SCIM bearer rotation. The rate
// actor grants no permission. Only the invocation that confirms its new
// commit may return a bearer; recovery and replay return metadata only.
// Calls honor cancellation, support concurrency and retain no HTTP state.
type ManagedConnectionCookieRotator interface {
	ConnectionRotateCookieRateActor(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	PrepareConnectionRotateCookie(context.Context, scimpostgres.ConnectionRotatePreparationRequest, session.CSRFToken) (identity.Command, error)
	ConnectionRotateCookie(context.Context, scimpostgres.ConnectionRotateRequest, session.CSRFToken) (scimpostgres.ConnectionRotateResult, error)
}

// ManagedRotationConfig selects exact browser rotation. Use the original
// session Cookie and the existing shared SecretRate; borrow native and rate
// owners for the lifetime of requests. TrustedOrigins and Network are copied.
// MaximumDuration is 1ms..30s, with earlier request deadlines winning.
type ManagedRotationConfig struct {
	Network         identityhttp.NetworkConfig
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Rotator         ManagedConnectionCookieRotator
	SecretRate      *identityhttp.KeyedSecretRateLimiter
	MaximumDuration time.Duration
}

// Format redacts borrowed runtime custody.
func (ManagedRotationConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedRotationConfig(redacted)"))
}

// MarshalJSON refuses implicit export of runtime custody.
func (ManagedRotationConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit export of runtime custody.
func (ManagedRotationConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedRotationFeature opts into only POST /v1/scim/connection-rotate.
// It requires one session cookie, exact HTTPS Origin and the original stored
// synchronizer. There is no Authorization header or client idempotency key.
// For coexistence, combine disjoint operations under feature ID "scim".
func NewManagedRotationFeature(c ManagedRotationConfig) (identityhttp.Feature, error) {
	return NewManagedRotationFeatureWithMiddleware(c, nil)
}

// NewManagedRotationFeatureWithMiddleware adds trusted synchronous hooks.
// Hooks cannot replace decoded credentials, target or original native command.
func NewManagedRotationFeatureWithMiddleware(c ManagedRotationConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Rotator) || !c.SecretRate.Configured() || len(c.Network.TenantHosts) == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	handler, err := newManagedRotationHandler(c, cookie.Name, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedRotationOperation, Handler: handler,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: managedRotationMaximumBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedRotationWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedRotationInput struct {
	facts  identityhttp.NetworkFacts
	target scimpostgres.ConnectionRotatePreparationRequest
	csrf   session.CSRFToken
	actor  identity.UserID
}

func newManagedRotationHandler(c ManagedRotationConfig, cookie string, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	ingress, err := newManagedBrowserIngress(c.Network, c.TrustedOrigins, cookie, managedRotationMaximumBytes)
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[managedRotationInput]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: managedBrowserMutationReject,
		Decode: func(r *http.Request) (in managedRotationInput, err error) {
			browser, err := ingress.read(r, managedRotationPath, identityhttp.HeaderForbidden)
			if err != nil {
				return in, err
			}
			in.facts, in.target.Authentication = browser.facts, browser.authentication
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](ingress.decoder, r)
			var id string
			if err != nil || len(body) != 2 || json.Unmarshal(body["connectionID"], &id) != nil ||
				json.Unmarshal(body["expectedVersion"], &in.target.ExpectedVersion) != nil ||
				in.target.ExpectedVersion == 0 || in.target.ExpectedVersion == math.MaxUint64 {
				return in, identityhttp.ErrInvalidInput
			}
			in.target.ConnectionID, err = scim.ParseConnectionID(id)
			if err != nil {
				return in, identityhttp.ErrInvalidInput
			}
			in.csrf, err = ingress.synchronizer(r)
			return in, err
		},
		Authenticate: func(r *http.Request, in managedRotationInput) (managedRotationInput, error) {
			var err error
			in.actor, err = c.Rotator.ConnectionRotateCookieRateActor(r.Context(), in.target.Authentication, in.csrf)
			if err != nil {
				return in, err
			}
			if _, err := identity.ParseSubjectID(string(in.actor)); err != nil {
				return in, identityhttp.ErrUnavailable
			}
			return in, nil
		},
		Admit: func(r *http.Request, in managedRotationInput) error {
			result, err := c.SecretRate.AdmitSCIMConnectionRotate(r.Context(), in.facts, in.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return managedReadFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in managedRotationInput) {
			handleManagedRotation(w, r, c.Rotator, in)
		},
	})
}

type managedRotationResponse struct {
	Connection                ManagedConnectionView `json:"connection"`
	PreviousBearerDisposition string                `json:"previousBearerDisposition"`
	Bearer                    string                `json:"bearer,omitempty"`
	TokenID                   scim.TokenID          `json:"tokenID,omitempty"`
}

func handleManagedRotation(w http.ResponseWriter, r *http.Request, rotator ManagedConnectionCookieRotator, in managedRotationInput) {
	ctx := r.Context()
	if ctx.Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	command, err := rotator.PrepareConnectionRotateCookie(ctx, in.target, in.csrf)
	if err != nil {
		managedBrowserMutationReject(w, r, err)
		return
	}
	if command == (identity.Command{}) || ctx.Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	result, err := rotator.ConnectionRotateCookie(ctx, scimpostgres.ConnectionRotateRequest{
		Authentication: in.target.Authentication, ConnectionID: in.target.ConnectionID,
		ExpectedVersion: in.target.ExpectedVersion, Command: command,
	}, in.csrf)
	if err != nil {
		managedBrowserMutationReject(w, r, err)
		return
	}
	view, err := projectManagedRotation(in, result)
	if err != nil {
		managedBrowserMutationReject(w, r, err)
		return
	}
	response, err := json.Marshal(view)
	defer clear(response)
	if err != nil || len(response) > managedRotationMaximumBytes || ctx.Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	managedReadWrite(w, http.StatusOK, response)
}

func projectManagedRotation(in managedRotationInput, result scimpostgres.ConnectionRotateResult) (managedRotationResponse, error) {
	record := result.Connection
	previous, err := scim.ParseTokenID(string(result.PreviousCredentialID))
	if err != nil || result.PreviousBearerDisposition != scimpostgres.PreviousBearerRevoked ||
		record.Scope().ProviderConnectionID != in.target.ConnectionID || record.Version() != in.target.ExpectedVersion+1 ||
		record.DeprovisionPolicy() != scim.RemoveMembership {
		return managedRotationResponse{}, identityhttp.ErrUnavailable
	}
	view, err := managedConnectionView(record, in.facts.TenantID(), "")
	if err != nil {
		return managedRotationResponse{}, err
	}
	bearer := result.Bearer.Token()
	if bearer == "" {
		return managedRotationResponse{Connection: view, PreviousBearerDisposition: "revoked"}, nil
	}
	tokenID := result.TokenID()
	if !managedCreateBearer(bearer) || bearer == in.target.Authentication.Bearer.Token() || tokenID == "" || tokenID == previous {
		return managedRotationResponse{}, identityhttp.ErrUnavailable
	}
	return managedRotationResponse{Connection: view, PreviousBearerDisposition: "revoked", Bearer: bearer, TokenID: tokenID}, nil
}
