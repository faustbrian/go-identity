package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	providerDeleteOperation = "identity.sso.provider.delete"
	providerDeletePath      = "/v1/sso/provider/delete"
	// Canonical HTTP synchronizers retain the original session-issuance bound;
	// this is separate from the native owner's shorter current-authority lease.
	providerDeleteCSRFMaximumAge = 24 * time.Hour
)

// ProviderDeleteBrowser carries original cookie and CSRF custody from a
// mapped HTTPS tenant. It is not a principal or org:sso-write proof.
type ProviderDeleteBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (ProviderDeleteBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.ProviderDeleteBrowser(redacted)"))
}
func (ProviderDeleteBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (ProviderDeleteBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// ProviderDeleteOwner authenticates original cookie/CSRF custody and current
// org:sso-write in its fixed trusted organization. It invokes only native
// deletion admission/recovery, preserving the original provider/version and
// current primary authority at write and disclosure. Matching repeats retain
// the original cascade. It must not turn a confirmed rollback into a retry.
// No transport admission grants native authority or cleanup permission.
// Calls must honor ctx and support concurrent requests.
type ProviderDeleteOwner interface {
	DeleteProvider(context.Context, ProviderDeleteBrowser, sso.ProviderDeleteRequest) (sso.ProviderDeleteResult, error)
}

// ProviderDeleteAdminRate enters the shared canonical rate.admin budget using
// the current primary session's user, never a caller-selected actor. It must
// share counters with other administrative operations and fail closed when
// unavailable. Retry-After is meaningful only with ErrRateLimited.
type ProviderDeleteAdminRate interface {
	Configured() bool
	AdmitProviderDelete(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// ProviderDeleteConfig opts into only canonical browser deletion admission.
// Sessions must read current primary authority, not a cached positive model.
// Origins are exact mapped HTTPS origins; bearer and Referer fallbacks are
// forbidden. Borrowed dependencies must outlive the handler and be safe for
// concurrent calls. No provider network operation occurs during construction.
type ProviderDeleteConfig struct {
	Network         identityhttp.NetworkConfig
	TrustedOrigins  []identityhttp.Origin
	Cookie          session.CookiePolicy
	Sessions        *session.SessionService
	AdminRate       ProviderDeleteAdminRate
	Owner           ProviderDeleteOwner
	Now             func() time.Time
	MaximumDuration time.Duration
}

type providerDeleteHTTP struct {
	config  ProviderDeleteConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

type providerDeleteHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    ProviderDeleteBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    sso.ProviderDeleteRequest
}

// NewProviderDeleteFeature opts into exactly POST /v1/sso/provider/delete.
// Preserve provider/version on matching repeats, without an Idempotency-Key.
// This selects only the native generation-one pending admission projection;
// it exposes no cascade workers, terminal deletion, retry-after-rollback,
// enablement, disablement, credential lifecycle or sign-in operation.
func NewProviderDeleteFeature(c ProviderDeleteConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if !c.Sessions.Configured() || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.Owner) {
		return invalid()
	}
	if c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || len(c.Network.TenantHosts) == 0 {
		return invalid()
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return invalid()
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return invalid()
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return invalid()
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return invalid()
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return invalid()
	}
	h := providerDeleteHTTP{c, network, decoder, csrf, cookie.Name}
	handler, err := h.pipeline()
	if err != nil {
		return invalid()
	}
	// #nosec G101 -- CSRF header name and policy, not a credential.
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: providerDeleteOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerDeleteCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return invalid()
	}
	op.Wire = providerDeleteWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: []identityhttp.OperationDescriptor{op}})
}

func (h providerDeleteHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerDeleteHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s providerDeleteHTTPState) (providerDeleteHTTPState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(providerDeleteCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s providerDeleteHTTPState) error {
			retry, err := h.config.AdminRate.AdmitProviderDelete(r.Context(), s.facts, providerDeleteOperation, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return discoveryRateDenial{retry: retry}
			}
			if err != nil || s.read.ValidateAt(h.config.Now()) != nil {
				return sso.ErrUnavailable
			}
			return nil
		},
		Handle: h.execute,
	})
}

func (h providerDeleteHTTP) decode(r *http.Request) (providerDeleteHTTPState, error) {
	var s providerDeleteHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != providerDeletePath || r.URL.EscapedPath() != providerDeletePath || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !discoveryHeadersAllowed(r, facts) {
		return s, sso.ErrForbidden
	}
	if _, _, err = h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err = h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	cookie, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return s, sso.ErrForbidden
	}
	token, err := session.ParseToken(cookie.Token())
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, sso.ErrForbidden
	}
	s.facts = facts
	s.browser = ProviderDeleteBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, err = providerDeleteDecode(body)
	return s, err
}

func providerDeleteDecode(body map[string]json.RawMessage) (sso.ProviderDeleteRequest, error) {
	var request sso.ProviderDeleteRequest
	if len(body) != 2 || json.Unmarshal(body["providerID"], &request.ProviderID) != nil || json.Unmarshal(body["expectedVersion"], &request.ExpectedVersion) != nil || request.ExpectedVersion == math.MaxUint64 || request.Validate() != nil {
		return sso.ProviderDeleteRequest{}, identityhttp.ErrInvalidInput
	}
	return request, nil
}

func (h providerDeleteHTTP) execute(w http.ResponseWriter, r *http.Request, s providerDeleteHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	out, err := h.config.Owner.DeleteProvider(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	cascade := out.Cascade
	// Native deletion admission/recovery returns its original generation-one
	// pending receipt (provider_deletion_work.go). Only the owning reconciler
	// can establish a later status; this operation must not infer cleanup.
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || cascade.Validate() != nil || cascade.Generation != 1 || cascade.Status != organization.CascadeDeletionPending || len(cascade.ExternalLimitations) != 0 {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, providerDeleteResponse{providerDeleteCascadeResponse{cascade.CascadeID, cascade.Generation, "deletion-pending", []struct{}{}}})
}

type providerDeleteResponse struct {
	Cascade providerDeleteCascadeResponse `json:"cascade"`
}
type providerDeleteCascadeResponse struct {
	CascadeID           organization.CascadeID `json:"cascadeID"`
	Generation          uint64                 `json:"generation"`
	Status              string                 `json:"status"`
	ExternalLimitations []struct{}             `json:"externalLimitations"`
}
