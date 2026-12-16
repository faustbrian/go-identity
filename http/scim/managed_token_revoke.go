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
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const (
	managedTokenRevokeOperation    = "identity.scim.connection-token-revoke" // #nosec G101 -- operation identifier, not a credential.
	managedTokenRevokePath         = "/v1/scim/connection-token-revoke"      // #nosec G101 -- API route path, not a credential.
	managedTokenRevokeMaximumBytes = 4096
)

// ManagedConnectionTokenRevoker owns fresh administrator authorization, exact
// original-command preparation and atomic withdrawal or replay. Only a
// confirmed original withdrawal returns Revoked with nil error. The methods
// honor cancellation, support concurrent calls and retain no HTTP state.
type ManagedConnectionTokenRevoker interface {
	PrepareConnectionTokenRevoke(context.Context, scimpostgres.ConnectionTokenRevokePreparationRequest) (identity.Command, error)
	ConnectionTokenRevoke(context.Context, scimpostgres.ConnectionTokenRevokeRequest) (scimpostgres.ConnectionTokenRevokeResult, error)
}

// ManagedTokenRevokeConfig selects exact managed token withdrawal. Sessions
// supplies the current actor for the same AdminRate used by other admin routes;
// Revoker independently checks fresh org:scim-credentials. Now and borrowed
// owners must be concurrency-safe and outlive requests. Network is copied.
// MaximumDuration is 1ms..30s; earlier request deadlines win.
type ManagedTokenRevokeConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Revoker         ManagedConnectionTokenRevoker
	AdminRate       *organizationhttp.AdminRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format redacts borrowed runtime and credential custody.
func (ManagedTokenRevokeConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedTokenRevokeConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedTokenRevokeConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedTokenRevokeConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedTokenRevokeFeature selects only POST
// /v1/scim/connection-token-revoke, with an explicit current administrator
// session bearer and no client retry key. Cookies grant no authority.
// Combine disjoint operations under one canonical feature ID "scim" when
// also selecting other SCIM routes. Construction performs no owner IO.
func NewManagedTokenRevokeFeature(c ManagedTokenRevokeConfig) (identityhttp.Feature, error) {
	return NewManagedTokenRevokeFeatureWithMiddleware(c, nil)
}

// NewManagedTokenRevokeFeatureWithMiddleware additionally selects synchronous
// trusted pipeline hooks. Hooks cannot replace the authenticated session,
// original command or validated target.
func NewManagedTokenRevokeFeatureWithMiddleware(c ManagedTokenRevokeConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if !c.Sessions.Configured() || missingManagedOwner(c.Revoker) || !c.AdminRate.Configured() ||
		c.Now == nil || len(c.Network.TenantHosts) == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	handler, err := newManagedTokenRevokeHandler(c, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedTokenRevokeOperation, Handler: handler,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: managedTokenRevokeMaximumBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedTokenRevokeWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedTokenRevokeInput struct {
	facts    identityhttp.NetworkFacts
	observed session.GetResult
	actor    identity.UserID
	target   scimpostgres.ConnectionTokenRevokePreparationRequest
}

func newManagedTokenRevokeHandler(c ManagedTokenRevokeConfig, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	limits := c.Network.Limits
	limits.MaximumBodyBytes = min(limits.MaximumBodyBytes, managedTokenRevokeMaximumBytes)
	limits.MaximumDecodedBytes = min(limits.MaximumDecodedBytes, managedTokenRevokeMaximumBytes)
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[managedTokenRevokeInput]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: managedMutationReject,
		Decode: func(r *http.Request) (in managedTokenRevokeInput, err error) {
			if r.URL.Path != managedTokenRevokePath || r.URL.EscapedPath() != r.URL.Path {
				return in, managedReadFailure{status: http.StatusNotFound, code: "not_found"}
			}
			if r.Method != http.MethodPost {
				return in, managedReadFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return in, identityhttp.ErrInvalidInput
			}
			in.facts, err = network.Resolve(r)
			if err != nil {
				return in, err
			}
			if in.facts.Scheme() != "https" || in.facts.Realm() != identityhttp.RealmTenant {
				return in, identity.ForbiddenError{}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return in, identityhttp.ErrInvalidInput
			}
			in.target.Authentication.Bearer, _, err = decoder.Bearer(r, identityhttp.HeaderRequired)
			if err != nil {
				return in, managedReadFailure{status: http.StatusUnauthorized, code: "unauthenticated"}
			}
			in.target.Authentication.TenantID = in.facts.TenantID()
			// Keep the original field spelling. encoding/json's typed struct
			// lookup otherwise accepts case aliases outside the closed schema.
			body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
			var connectionID, tokenID string
			if err != nil || len(body) != 3 ||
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
			return in, nil
		},
		Authenticate: func(r *http.Request, in managedTokenRevokeInput) (managedTokenRevokeInput, error) {
			var err error
			in.observed, in.actor, err = authenticateManagedAdministrator(r.Context(), c.Sessions, in.facts, in.target.Authentication.Bearer, c.Now)
			return in, err
		},
		Admit: func(r *http.Request, in managedTokenRevokeInput) error {
			out, err := c.AdminRate.AdmitSCIMConnectionTokenRevoke(r.Context(), in.facts, in.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return managedReadFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: out.RetryAfter}
			}
			if err != nil || !out.Allowed || in.observed.ValidateAt(c.Now()) != nil {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in managedTokenRevokeInput) {
			executeManagedTokenRevoke(w, r, c, in)
		},
	})
}

func executeManagedTokenRevoke(w http.ResponseWriter, r *http.Request, c ManagedTokenRevokeConfig, in managedTokenRevokeInput) {
	current := func() bool { return r.Context().Err() == nil && in.observed.ValidateAt(c.Now()) == nil }
	if !current() {
		managedMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	command, err := c.Revoker.PrepareConnectionTokenRevoke(r.Context(), in.target)
	if err != nil {
		managedMutationReject(w, r, err)
		return
	}
	if command == (identity.Command{}) || !current() {
		managedMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	result, err := c.Revoker.ConnectionTokenRevoke(r.Context(), scimpostgres.ConnectionTokenRevokeRequest{
		Authentication: in.target.Authentication, ConnectionID: in.target.ConnectionID,
		ExpectedVersion: in.target.ExpectedVersion, TokenID: in.target.TokenID, Command: command,
	})
	if err != nil {
		managedMutationReject(w, r, err)
		return
	}
	if result.Propagation != scim.Revoked || !current() {
		managedMutationReject(w, r, identityhttp.ErrUnavailable)
		return
	}
	managedReadWrite(w, http.StatusOK, []byte(`{"propagation":"revoked"}`))
}
