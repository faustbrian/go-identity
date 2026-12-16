package scimhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const managedConnectionDeletePath = "/v1/scim/connection-delete"
const managedConnectionDeleteMaximumBytes = 4096

// ManagedConnectionCookieDeleter checks the current native browser session for
// quota attribution and independently owns protected deletion. The quota actor
// grants no deletion permission. Implementations borrow credentials for the
// bounded call and fence native authority and the original result atomically.
type ManagedConnectionCookieDeleter interface {
	ConnectionDeleteCookieRateActor(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	ConnectionDeleteCookie(context.Context, scimpostgres.ConnectionDeleteRequest, session.CSRFToken) (scim.ConnectionDeleteResult, error)
}

// ManagedConnectionDeleteConfig selects one cookie/CSRF route. Borrowed owners
// must be concurrency-safe and outlive requests. Construction snapshots the
// trusted network and origins. MaximumDuration is 1ms..30s; earlier deadlines win.
type ManagedConnectionDeleteConfig struct {
	Network         identityhttp.NetworkConfig
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Deleter         ManagedConnectionCookieDeleter
	AdminRate       *organizationhttp.AdminRateLimiter
	MaximumDuration time.Duration
}

// Format redacts runtime composition and credential ownership.
func (ManagedConnectionDeleteConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedConnectionDeleteConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime configuration export.
func (ManagedConnectionDeleteConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText rejects implicit runtime configuration export.
func (ManagedConnectionDeleteConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedConnectionDeleteFeature opts into POST /v1/scim/connection-delete.
// The exact HTTPS Origin, ordinary session cookie and stored synchronizer are
// required. A caller-supplied Idempotency-Key or bearer is not accepted.
// Combine disjoint selected SCIM operations under the single feature ID scim.
func NewManagedConnectionDeleteFeature(c ManagedConnectionDeleteConfig) (identityhttp.Feature, error) {
	return NewManagedConnectionDeleteFeatureWithMiddleware(c, nil)
}

// NewManagedConnectionDeleteFeatureWithMiddleware adds synchronous trusted
// hooks without granting authority to replace the session or native selector.
func NewManagedConnectionDeleteFeatureWithMiddleware(c ManagedConnectionDeleteConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Deleter) || !c.AdminRate.Configured() || len(c.Network.TenantHosts) == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	handler, err := newManagedConnectionDeleteHandler(c, cookie.Name, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedConnectionDeleteOperation, Handler: handler,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: managedConnectionDeleteMaximumBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedConnectionDeleteWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedConnectionDeleteInput struct {
	facts   identityhttp.NetworkFacts
	request scimpostgres.ConnectionDeleteRequest
	csrf    session.CSRFToken
	actor   identity.UserID
}

func newManagedConnectionDeleteHandler(c ManagedConnectionDeleteConfig, cookie string, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	ingress, err := newManagedBrowserIngress(c.Network, c.TrustedOrigins, cookie, managedConnectionDeleteMaximumBytes)
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[managedConnectionDeleteInput]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: managedBrowserMutationReject,
		Decode: func(r *http.Request) (in managedConnectionDeleteInput, err error) {
			browser, err := ingress.read(r, managedConnectionDeletePath, identityhttp.HeaderForbidden)
			if err != nil {
				return in, err
			}
			in.facts, in.request.Authentication = browser.facts, browser.authentication
			in.request.Selector, err = decodeManagedConnectionDelete(r, ingress.decoder)
			if err != nil {
				return in, err
			}
			in.csrf, err = ingress.synchronizer(r)
			return in, err
		},
		Authenticate: func(r *http.Request, in managedConnectionDeleteInput) (managedConnectionDeleteInput, error) {
			actor, err := c.Deleter.ConnectionDeleteCookieRateActor(r.Context(), in.request.Authentication, in.csrf)
			if err != nil {
				return in, err
			}
			if _, err := identity.ParseSubjectID(string(actor)); err != nil {
				return in, identityhttp.ErrUnavailable
			}
			in.actor = actor
			return in, nil
		},
		Admit: func(r *http.Request, in managedConnectionDeleteInput) error {
			result, err := c.AdminRate.AdmitSCIMConnectionDelete(r.Context(), in.facts, in.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return managedReadFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in managedConnectionDeleteInput) {
			result, err := c.Deleter.ConnectionDeleteCookie(r.Context(), in.request, in.csrf)
			if err != nil {
				managedConnectionDeleteReject(w, r, err)
				return
			}
			view, err := projectManagedConnectionDelete(result)
			if err != nil {
				managedBrowserMutationReject(w, r, err)
				return
			}
			body, err := json.Marshal(view)
			if err != nil || len(body) > managedConnectionDeleteMaximumBytes || r.Context().Err() != nil {
				managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			managedReadWrite(w, http.StatusOK, body)
		},
	})
}

func decodeManagedConnectionDelete(r *http.Request, decoder *identityhttp.RequestDecoder) (scim.ConnectionDeleteRequest, error) {
	var selector scim.ConnectionDeleteRequest
	// Preserve exact member spelling and reject trailers populated at EOF.
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(body) != 2 || len(r.Trailer) != 0 ||
		json.Unmarshal(body["connectionID"], &selector.ConnectionID) != nil ||
		json.Unmarshal(body["expectedVersion"], &selector.ExpectedVersion) != nil || selector.Validate() != nil {
		return scim.ConnectionDeleteRequest{}, identityhttp.ErrInvalidInput
	}
	return selector, nil
}

func managedConnectionDeleteReject(w http.ResponseWriter, r *http.Request, err error) {
	var command identity.CommandID
	var code string
	var status int
	var retry time.Duration
	var conflict identity.ConflictError
	var unknown identity.UnknownCommitError
	var pending identity.InProgressError
	switch {
	case errors.As(err, &conflict):
		// A stale selector can conflict before the native owner admits an ID.
		if conflict.CommandID == "" {
			managedBrowserMutationReject(w, r, err)
			return
		}
		command, code, status = conflict.CommandID, "conflict", http.StatusConflict
	case errors.As(err, &unknown):
		command, code, status = unknown.CommandID, "outcome_unknown", http.StatusServiceUnavailable
	case errors.As(err, &pending):
		command, code, status, retry = pending.CommandID, "in_progress", http.StatusConflict, pending.RetryAfter
	default:
		managedBrowserMutationReject(w, r, err)
		return
	}
	if _, parseErr := identity.ParseCommandID(string(command)); parseErr != nil || r.Context().Err() != nil {
		managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	if retry > 0 {
		delay := min(max(retry, time.Second), time.Hour)
		w.Header().Set("Retry-After", strconv.FormatInt(int64((delay+time.Second-1)/time.Second), 10))
	}
	// The native scoped ID is nonsecret and does not confer recovery authority.
	// No other error text or provider metadata crosses the transport.
	body := []byte(`{"error":` + strconv.Quote(code) + `,"commandID":` + strconv.Quote(string(command)) + `}`)
	managedReadWrite(w, status, body)
}
