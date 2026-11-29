package scimhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const (
	managedMappingUpdateOperation    = "identity.scim.connection-update"
	managedMappingUpdatePath         = "/v1/scim/connection-update"
	managedMappingUpdateMaximumBytes = 4096
)

// ManagedConnectionCookieUpdater owns current cookie session and synchronizer
// admission for rate attribution, then independently owns protected mapping
// update, including fresh organization permission, same-transaction CSRF and
// original keyed retry. The rate actor grants no write permission. Calls are
// bounded, concurrency-safe and borrow request credentials synchronously.
type ManagedConnectionCookieUpdater interface {
	ConnectionUpdateCookieRateActor(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	ConnectionUpdateCookie(context.Context, scimpostgres.ConnectionUpdateRequest, session.CSRFToken) (scimpostgres.ConnectionUpdateResult, error)
}

// ManagedMappingUpdateConfig selects a single bounded cookie/CSRF route.
// Use the original Session Cookie and existing shared AdminRate. TrustedOrigins
// and Network are snapshotted during construction. Limits must match native
// mapping parsing. MaximumDuration is 1ms..30s with earlier deadlines winning.
// Borrowed owners must outlive concurrent requests.
type ManagedMappingUpdateConfig struct {
	Network         identityhttp.NetworkConfig
	Cookie          session.CookiePolicy
	TrustedOrigins  []identityhttp.Origin
	Updater         ManagedConnectionCookieUpdater
	AdminRate       *organizationhttp.AdminRateLimiter
	Limits          scim.Limits
	MaximumDuration time.Duration
}

// Format redacts borrowed runtime custody.
func (ManagedMappingUpdateConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedMappingUpdateConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedMappingUpdateConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedMappingUpdateConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedMappingUpdateFeature opts into POST /v1/scim/connection-update.
// An ordinary session cookie, exact HTTPS Origin, original stored
// synchronizer, and one Idempotency-Key are required. No bearer or other
// SCIM operation is enabled. Combine disjoint routes under feature ID "scim".
func NewManagedMappingUpdateFeature(c ManagedMappingUpdateConfig) (identityhttp.Feature, error) {
	return NewManagedMappingUpdateFeatureWithMiddleware(c, nil)
}

// NewManagedMappingUpdateFeatureWithMiddleware adds synchronous trusted
// hooks. Hooks cannot replace the original session, key or target.
func NewManagedMappingUpdateFeatureWithMiddleware(c ManagedMappingUpdateConfig, middleware []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Updater) || !c.AdminRate.Configured() || len(c.Network.TenantHosts) == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if _, err := scim.ParseMappingPath("userName", nil, c.Limits); err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	handler, err := newManagedMappingUpdateHandler(c, cookie.Name, middleware)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedMappingUpdateOperation, Handler: handler,
		CSRF:                   identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
		MaximumSerializedBytes: managedMappingUpdateMaximumBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedMappingUpdateWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedMappingUpdateInput struct {
	facts   identityhttp.NetworkFacts
	request scimpostgres.ConnectionUpdateRequest
	csrf    session.CSRFToken
	actor   identity.UserID
}

func newManagedMappingUpdateHandler(c ManagedMappingUpdateConfig, cookie string, middleware []identityhttp.MiddlewareDescriptor) (http.Handler, error) {
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	limits := c.Network.Limits
	limits.MaximumBodyBytes = min(limits.MaximumBodyBytes, managedMappingUpdateMaximumBytes)
	limits.MaximumDecodedBytes = min(limits.MaximumDecodedBytes, managedMappingUpdateMaximumBytes)
	decoder, err := identityhttp.NewRequestDecoder(limits)
	if err != nil {
		return nil, err
	}
	origin, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{
		Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny,
	})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origin, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[managedMappingUpdateInput]{
		MaximumDuration: c.MaximumDuration, Middleware: middleware, Reject: managedMappingUpdateReject,
		Decode: func(r *http.Request) (in managedMappingUpdateInput, err error) {
			if r.URL.Path != managedMappingUpdatePath || r.URL.EscapedPath() != r.URL.Path {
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
			if _, err := origin.CheckBound(r, identityhttp.Origin(in.facts.Origin())); err != nil {
				return in, identity.ForbiddenError{}
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return in, identityhttp.ErrInvalidInput
			}
			in.request.IdempotencyKey, _, err = decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil {
				return in, identityhttp.ErrInvalidInput
			}
			in.request.Authentication.Bearer, _, err = decoder.CookieBearer(r, cookie, identityhttp.HeaderRequired)
			if err != nil {
				return in, managedReadFailure{status: http.StatusUnauthorized, code: "unauthenticated"}
			}
			in.request.Authentication.TenantID = in.facts.TenantID()
			if err := decodeManagedMappingUpdate(r, decoder, c.Limits, &in.request); err != nil {
				return in, err
			}
			in.csrf, _, err = identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return in, identity.ForbiddenError{}
			}
			return in, nil
		},
		Authenticate: func(r *http.Request, in managedMappingUpdateInput) (managedMappingUpdateInput, error) {
			var err error
			in.actor, err = c.Updater.ConnectionUpdateCookieRateActor(r.Context(), in.request.Authentication, in.csrf)
			if err != nil {
				return in, err
			}
			if _, err := identity.ParseSubjectID(string(in.actor)); err != nil {
				return in, identityhttp.ErrUnavailable
			}
			return in, nil
		},
		Admit: func(r *http.Request, in managedMappingUpdateInput) error {
			result, err := c.AdminRate.AdmitSCIMConnectionUpdate(r.Context(), in.facts, in.actor)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return managedReadFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: result.RetryAfter}
			}
			if err != nil || !result.Allowed {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, in managedMappingUpdateInput) {
			result, err := c.Updater.ConnectionUpdateCookie(r.Context(), in.request, in.csrf)
			if err != nil {
				managedMutationReject(w, r, err)
				return
			}
			view, err := projectManagedMappingUpdate(in, result.Connection)
			if err != nil {
				managedMutationReject(w, r, err)
				return
			}
			response, err := json.Marshal(struct {
				Connection ManagedConnectionView `json:"connection"`
			}{Connection: view})
			if err != nil || len(response) > managedMappingUpdateMaximumBytes || r.Context().Err() != nil {
				managedMutationReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			managedReadWrite(w, http.StatusOK, response)
		},
	})
}

func managedMappingUpdateReject(w http.ResponseWriter, r *http.Request, err error) {
	var failure managedReadFailure
	if errors.As(err, &failure) && failure.status == http.StatusUnauthorized {
		// Unlike other managed routes this profile must not advertise Bearer
		// authentication for a missing or malformed browser cookie.
		managedReadWrite(w, http.StatusUnauthorized, []byte(`{"error":"unauthenticated"}`))
		return
	}
	managedMutationReject(w, r, err)
}

func decodeManagedMappingUpdate(r *http.Request, decoder *identityhttp.RequestDecoder, limits scim.Limits, out *scimpostgres.ConnectionUpdateRequest) error {
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	var org, provider, connection, policy string
	var mappings []map[string]json.RawMessage
	if err != nil || len(body) != 6 ||
		json.Unmarshal(body["organizationID"], &org) != nil || json.Unmarshal(body["providerID"], &provider) != nil ||
		json.Unmarshal(body["connectionID"], &connection) != nil || json.Unmarshal(body["deprovisionPolicy"], &policy) != nil ||
		json.Unmarshal(body["expectedVersion"], &out.ExpectedVersion) != nil || out.ExpectedVersion == 0 || out.ExpectedVersion == math.MaxUint64 ||
		json.Unmarshal(body["mappings"], &mappings) != nil || len(mappings) < 1 || len(mappings) > 2 ||
		policy != "remove-membership" || !managedCreateProviderID(provider) {
		return identityhttp.ErrInvalidInput
	}
	if _, err := identity.ParseSubjectID(org); err != nil {
		return identityhttp.ErrInvalidInput
	}
	out.ConnectionID, err = scim.ParseConnectionID(connection)
	if err != nil {
		return identityhttp.ErrInvalidInput
	}
	out.OrganizationID, out.ProviderID, out.DeprovisionPolicy = organization.ID(org), scim.ProviderID(provider), scim.RemoveMembership
	entries := make([]scim.Mapping, len(mappings))
	hasUserName := false
	for i, item := range mappings {
		var source, target string
		var writable bool
		if len(item) != 3 || json.Unmarshal(item["source"], &source) != nil ||
			json.Unmarshal(item["target"], &target) != nil || json.Unmarshal(item["writable"], &writable) != nil || !writable ||
			(source != "userName" && source != "displayName") {
			return identityhttp.ErrInvalidInput
		}
		path, err := scim.ParseMappingPath(source, nil, limits)
		if err != nil {
			return identityhttp.ErrInvalidInput
		}
		hasUserName = hasUserName || source == "userName"
		entries[i] = scim.Mapping{Source: path, Target: target, Writable: true}
	}
	if !hasUserName {
		return identityhttp.ErrInvalidInput
	}
	out.Mappings, err = scim.NewMappingSet(entries)
	if err != nil {
		return identityhttp.ErrInvalidInput
	}
	return nil
}

func projectManagedMappingUpdate(in managedMappingUpdateInput, record scim.ConnectionRecord) (ManagedConnectionView, error) {
	scope := record.Scope()
	if scope.ProviderID != in.request.ProviderID || scope.ProviderConnectionID != in.request.ConnectionID ||
		record.Version() != in.request.ExpectedVersion+1 || record.DeprovisionPolicy() != in.request.DeprovisionPolicy {
		return ManagedConnectionView{}, identityhttp.ErrUnavailable
	}
	order := func(a, b scim.Mapping) int { return strings.Compare(a.Source.String(), b.Source.String()) }
	got, want := record.Mappings().Entries(), in.request.Mappings.Entries()
	slices.SortFunc(got, order)
	slices.SortFunc(want, order)
	if !slices.EqualFunc(got, want, func(a, b scim.Mapping) bool {
		return a.Source.String() == b.Source.String() && a.Target == b.Target && a.Writable == b.Writable
	}) {
		return ManagedConnectionView{}, identityhttp.ErrUnavailable
	}
	return managedConnectionView(record, in.facts.TenantID(), in.request.OrganizationID)
}
