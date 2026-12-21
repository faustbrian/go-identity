package scimhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
)

const (
	managedConnectionReconcileOperation    = "identity.scim.connection-reconcile"
	managedConnectionReconcilePath         = "/v1/scim/connection-reconcile"
	managedConnectionReconcileMaximumBytes = 4096
	// PUBLIC_CONTRACTS identity.scim.connection-reconcile request/result v1
	// bounds opaque continuations independently of the general SCIM string limit.
	managedConnectionReconcileMaximumCursor = 512
	managedConnectionReconcileMaximumItems  = 500
)

// ManagedConnectionCookieReconciler owns selected native admission and recovery.
// The rate actor authenticates the current cookie and stored synchronizer, but
// grants no reconciliation authority. ConnectionReconcileCookie independently
// rechecks current fresh org:scim-reconcile authority before execution and
// disclosure, binds the original key and selector to its native command, and
// proves the result's organization/provider attribution and opaque cursors.
// Dry-run must never apply repairs. The selected membership-withdrawal Apply
// owner returns Remove=1 only after the actual sole native child committed;
// the separately selected Group source-repair owner returns Update=1 only
// after its actual registered SSO child and source checkpoint are committed.
// Unknown or denied outcomes are errors, never a successful partial result.
// Calls borrow credentials synchronously,
// honor cancellation and deadlines, and must be safe for concurrent requests.
type ManagedConnectionCookieReconciler interface {
	ConnectionReconcileCookieRateActor(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	ConnectionReconcileCookie(context.Context, organization.Authentication, session.CSRFToken, identity.IdempotencyKey, scim.ConnectionReconcileRequest) (scim.ConnectionReconcileResult, error)
}

// ManagedConnectionReconcileConfig selects bounded dry-run inspection by default.
// Reuse the ordinary cookie and shared AdminRate. Limits must describe the
// selected native executor; construction snapshots trusted network/origins.
// Borrowed owners must outlive requests. MaximumDuration is 1ms..30s, with
// earlier native or request deadlines winning.
type ManagedConnectionReconcileConfig struct {
	Network         identityhttp.NetworkConfig
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Reconciler      ManagedConnectionCookieReconciler
	AdminRate       *organizationhttp.AdminRateLimiter
	Limits          scim.Limits
	MaximumDuration time.Duration
	// MembershipWithdrawal selects only the native one-membership-withdrawal
	// Apply profile instead of dry-run. Reconciler must select that exact native
	// cookie owner; other modes, noninitial cursor and limits other than one reject.
	MembershipWithdrawal bool
	// GroupSourceRepair instead selects one native mapped Group membership
	// add/repair: Apply, limit one and the initial empty cursor, with Update=1
	// only after the actual registered child committed. Supply that exact native
	// cookie owner; this flag grants no repair authority. Apply selections are
	// mutually exclusive and the default remains dry-run only.
	GroupSourceRepair bool
}

// Format redacts runtime credential ownership.
func (ManagedConnectionReconcileConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedConnectionReconcileConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedConnectionReconcileConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedConnectionReconcileConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedConnectionReconcileFeature selects POST /v1/scim/connection-reconcile
// with the explicitly selected closed mode. It requires the exact HTTPS tenant Origin, ordinary
// session cookie, stored synchronizer and exactly one original Idempotency-Key.
// MembershipWithdrawal and GroupSourceRepair select distinct bounded native
// Apply profiles; the default remains dry-run only. It enables no SCIM bearer
// authority. Combine disjoint selected routes under the single feature ID scim.
func NewManagedConnectionReconcileFeature(c ManagedConnectionReconcileConfig) (identityhttp.Feature, error) {
	return NewManagedConnectionReconcileFeatureWithMiddleware(c, nil)
}

// NewManagedConnectionReconcileFeatureWithMiddleware adds synchronous trusted
// hooks; hooks cannot replace the original session, synchronizer, key or intent.
func NewManagedConnectionReconcileFeatureWithMiddleware(c ManagedConnectionReconcileConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	mode, _ := managedConnectionReconcileProfile(c.MembershipWithdrawal || c.GroupSourceRepair)
	probe := scim.ConnectionReconcileRequest{ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 1, Mode: mode, Limit: 1}
	if c.MembershipWithdrawal && c.GroupSourceRepair || missingManagedOwner(c.Reconciler) || !c.AdminRate.Configured() || len(c.Network.TenantHosts) == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || probe.Validate(c.Limits) != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	handler, err := newManagedConnectionReconcileHandler(c, cookie.Name, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedConnectionReconcileOperation, Handler: handler,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: managedConnectionReconcileMaximumBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedConnectionReconcileWire(cookie.Name, c.Limits, c.MembershipWithdrawal, c.GroupSourceRepair)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedConnectionReconcileInput struct {
	facts          identityhttp.NetworkFacts
	authentication organization.Authentication
	csrf           session.CSRFToken
	key            identity.IdempotencyKey
	selector       scim.ConnectionReconcileRequest
	actor          identity.UserID
}

func newManagedConnectionReconcileHandler(c ManagedConnectionReconcileConfig, cookie string, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	ingress, err := newManagedBrowserIngress(c.Network, c.TrustedOrigins, cookie, min(uint64(managedConnectionReconcileMaximumBytes), unsignedByteLimit(c.Limits.BodyBytes)))
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[managedConnectionReconcileInput]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: managedBrowserMutationReject,
		Decode: func(r *http.Request) (in managedConnectionReconcileInput, err error) {
			browser, err := ingress.read(r, managedConnectionReconcilePath, identityhttp.HeaderRequired)
			if err != nil {
				return in, err
			}
			in.facts, in.authentication, in.key = browser.facts, browser.authentication, browser.key
			in.selector, err = decodeManagedConnectionReconcile(r, ingress.decoder, c.Limits, c.MembershipWithdrawal || c.GroupSourceRepair)
			if err != nil {
				return in, err
			}
			in.csrf, err = ingress.synchronizer(r)
			return in, err
		},
		Authenticate: func(r *http.Request, in managedConnectionReconcileInput) (managedConnectionReconcileInput, error) {
			var err error
			in.actor, err = c.Reconciler.ConnectionReconcileCookieRateActor(r.Context(), in.authentication, in.csrf)
			if err != nil {
				return in, err
			}
			if _, err := identity.ParseSubjectID(string(in.actor)); err != nil {
				return in, identityhttp.ErrUnavailable
			}
			return in, nil
		},
		Admit: func(r *http.Request, in managedConnectionReconcileInput) error {
			result, err := c.AdminRate.AdmitSCIMConnectionReconcile(r.Context(), in.facts, in.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return managedReadFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in managedConnectionReconcileInput) {
			result, err := c.Reconciler.ConnectionReconcileCookie(r.Context(), in.authentication, in.csrf, in.key, in.selector)
			if err != nil {
				managedBrowserMutationReject(w, r, err)
				return
			}
			view, err := projectManagedConnectionReconcile(in, result, c.Limits, c.GroupSourceRepair)
			if err != nil {
				managedBrowserMutationReject(w, r, err)
				return
			}
			body, err := json.Marshal(view)
			if err != nil || len(body) > min(managedConnectionReconcileMaximumBytes, c.Limits.ResponseBytes) || r.Context().Err() != nil {
				managedBrowserMutationReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			managedReadWrite(w, http.StatusOK, body)
		},
	})
}

func managedConnectionReconcileProfile(apply bool) (scim.ConnectionReconcileMode, string) {
	if apply {
		return scim.ConnectionReconcileApply, "apply"
	}
	return scim.ConnectionReconcileDryRun, "dry-run"
}

func decodeManagedConnectionReconcile(r *http.Request, decoder *identityhttp.RequestDecoder, limits scim.Limits, apply bool) (scim.ConnectionReconcileRequest, error) {
	var out scim.ConnectionReconcileRequest
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	selectedMode, selectedName := managedConnectionReconcileProfile(apply)
	var mode string
	if err != nil || len(r.Trailer) != 0 || (len(body) != 4 && len(body) != 5) ||
		json.Unmarshal(body["connectionID"], &out.ConnectionID) != nil ||
		json.Unmarshal(body["expectedVersion"], &out.ExpectedVersion) != nil ||
		json.Unmarshal(body["mode"], &mode) != nil || mode != selectedName ||
		json.Unmarshal(body["limit"], &out.Limit) != nil || out.Limit > managedConnectionReconcileMaximumItems {
		return out, identityhttp.ErrInvalidInput
	}
	if cursor, present := body["cursor"]; present {
		var value *string
		if json.Unmarshal(cursor, &value) != nil || value == nil || len(*value) > managedConnectionReconcileMaximumCursor {
			return out, identityhttp.ErrInvalidInput
		}
		out.Cursor = *value
	} else if len(body) != 4 {
		return out, identityhttp.ErrInvalidInput
	}
	out.Mode = selectedMode
	if out.Validate(limits) != nil || apply && (out.Limit != 1 || out.Cursor != "") {
		return out, identityhttp.ErrInvalidInput
	}
	return out, nil
}
