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
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	enforcementUpdateOperation = "identity.sso.enforcement.update"
	enforcementUpdatePath      = "/v1/sso/enforcement/update"
	// Canonical HTTP synchronizers retain the original issuance-plus-24-hour
	// bound, independently of native fresh-factor and current-authority leases.
	enforcementUpdateCSRFMaximumAge = 24 * time.Hour
)

// EnforcementUpdateBrowser preserves original cookie and CSRF custody from
// the mapped HTTPS tenant. It is not a principal or org:sso-enforce proof.
type EnforcementUpdateBrowser struct {
	TenantID identity.TenantID
	Network  netip.Addr
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

func (EnforcementUpdateBrowser) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.EnforcementUpdateBrowser(redacted)"))
}
func (EnforcementUpdateBrowser) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (EnforcementUpdateBrowser) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// EnforcementUpdateRequest is the v1 identity.sso.enforcement.update request
// without its command identity: a browser holds no server-owned CommandID, so
// the one Idempotency-Key maps to it and the same key and request replay the
// original completion. VerifiedDomains (1..128 canonical, unique) and
// RecoveryExclusions (0..32, bound to the trusted tenant and organization)
// are declared, never trusted; the native owner compares them with what it
// derives. OrganizationID only corroborates the owner's trusted scope and
// grants no authority. Preserve every field and Key across retries.
type EnforcementUpdateRequest struct {
	OrganizationID     organization.ID
	ExpectedVersion    uint64
	Mode               sso.EnforcementMode
	VerifiedDomains    []string
	RecoveryExclusions []sso.RecoveryExclusion
	Key                identity.IdempotencyKey
}

// EnforcementUpdateOwner authenticates the original cookie and synchronizer
// and binds the requested organization to its configured trusted scope. It must
// invoke the real native activation/deactivation owner, preserving exact keyed
// command identity, fresh org:sso-enforce, original password/TOTP custody,
// expected policy revision and native lockout/recovery safety checks at mutation
// and recovery/disclosure. Recovery exclusions come only from native authority,
// never client input. Transport checks do not replace these invariants. Calls
// must honor ctx and support concurrency; unknown outcomes return no policy.
type EnforcementUpdateOwner interface {
	UpdateEnforcement(context.Context, EnforcementUpdateBrowser, EnforcementUpdateRequest) (sso.EnforcementUpdateResult, error)
}

// EnforcementUpdateAdminRate enters the shared canonical rate.admin budget
// using the current primary session user, not request-selected actor data. It
// must share counters across administrative operations and fail closed when
// unavailable. Retry-After is meaningful only with ErrRateLimited.
type EnforcementUpdateAdminRate interface {
	Configured() bool
	AdmitEnforcementUpdate(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

// EnforcementUpdateConfig opts into only the canonical browser policy update.
// Sessions must read current primary authority. TrustedOrigins are exact mapped
// HTTPS origins; bearer and Referer fallbacks are forbidden. Borrowed dependencies
// must remain alive and concurrency-safe for the handler's lifetime. Construction
// starts no I/O, factors, policy storage or recovery-capability issuance.
type EnforcementUpdateConfig struct {
	Network        identityhttp.NetworkConfig
	TrustedOrigins []identityhttp.Origin
	Cookie         session.CookiePolicy
	Sessions       *session.SessionService
	AdminRate      EnforcementUpdateAdminRate
	Owner          EnforcementUpdateOwner
	// Exclusions, when set, also selects POST
	// /v1/sso/enforcement/recovery-exclusion, the caller's own derived
	// recovery exclusion read, on the same cookie, origin, CSRF and quota.
	Exclusions      EnforcementRecoveryExclusionOwner
	Now             func() time.Time
	MaximumDuration time.Duration
}

type enforcementUpdateHTTP struct {
	config  EnforcementUpdateConfig
	network *identityhttp.NetworkResolver
	decoder *identityhttp.RequestDecoder
	csrf    *identityhttp.CSRFDecoder
	cookie  string
}

type enforcementUpdateHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    EnforcementUpdateBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    EnforcementUpdateRequest
}

// NewEnforcementUpdateFeature selects only POST /v1/sso/enforcement/update
// and its closed keyed wire. It exposes no general exclusion editor, protocol
// migration, factor verifier or emergency-recovery operation. Unsupported modes
// are invalid, never interpreted as disabled. Dependencies remain caller-owned.
func NewEnforcementUpdateFeature(c EnforcementUpdateConfig) (identityhttp.Feature, error) {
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
	h := enforcementUpdateHTTP{c, network, decoder, csrf, cookie.Name}
	handler, err := h.pipeline()
	if err != nil {
		return invalid()
	}
	// #nosec G101 -- CSRF header name and policy, not a credential.
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: enforcementUpdateOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: enforcementUpdateCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 65536})
	if err != nil {
		return invalid()
	}
	op.Wire = enforcementUpdateWire(cookie.Name)
	operations := []identityhttp.OperationDescriptor{op}
	if c.Exclusions != nil {
		if !configuredOwner(c.Exclusions) {
			return invalid()
		}
		read, err := h.recoveryExclusionPipeline()
		if err != nil {
			return invalid()
		}
		// #nosec G101 -- CSRF header name and policy, not a credential.
		exclusion, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: enforcementRecoveryExclusionOperation, Handler: read, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: enforcementUpdateCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return invalid()
		}
		exclusion.Wire = enforcementRecoveryExclusionWire()
		operations = append(operations, exclusion)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: operations})
}

func (h enforcementUpdateHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[enforcementUpdateHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s enforcementUpdateHTTPState) (enforcementUpdateHTTPState, error) {
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(enforcementUpdateCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s enforcementUpdateHTTPState) error {
			retry, err := h.config.AdminRate.AdmitEnforcementUpdate(r.Context(), s.facts, enforcementUpdateOperation, s.user)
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

func (h enforcementUpdateHTTP) decode(r *http.Request) (enforcementUpdateHTTPState, error) {
	var s enforcementUpdateHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != enforcementUpdatePath || r.URL.EscapedPath() != enforcementUpdatePath || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !discoveryHeadersAllowed(r, facts) {
		return s, sso.ErrForbidden
	}
	if _, _, err = h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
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
	s.browser = EnforcementUpdateBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.request, err = enforcementUpdateDecode(body, key, s.browser.TenantID)
	return s, err
}

func enforcementUpdateDecode(body map[string]json.RawMessage, key identity.IdempotencyKey, tenant identity.TenantID) (EnforcementUpdateRequest, error) {
	var request EnforcementUpdateRequest
	var organizationID, mode string
	invalid := func() (EnforcementUpdateRequest, error) {
		return EnforcementUpdateRequest{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 5 || !providerUpdateString(body, "organizationID", &organizationID, true) || !directoryProviderID(sso.ProviderID(organizationID)) ||
		json.Unmarshal(body["expectedVersion"], &request.ExpectedVersion) != nil || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 ||
		!providerUpdateString(body, "mode", &mode, true) {
		return invalid()
	}
	var err error
	request.Mode, err = sso.ParseEnforcementMode(mode)
	if err != nil {
		return invalid()
	}
	request.OrganizationID, request.Key = organization.ID(organizationID), key
	// Native activation reserves the final revision for a later ordinary or
	// emergency disable (EnforcementActivationService's predecessor bound).
	if mode == "required" && request.ExpectedVersion >= math.MaxUint64-1 {
		return invalid()
	}
	if json.Unmarshal(body["verifiedDomains"], &request.VerifiedDomains) != nil || len(request.VerifiedDomains) == 0 || len(request.VerifiedDomains) > 128 {
		return invalid()
	}
	seen := make(map[string]bool, len(request.VerifiedDomains))
	for _, domain := range request.VerifiedDomains {
		// The native owner compares canonical names. Require their exact
		// spelling here so retries never silently change request bytes.
		canonical, err := organization.CanonicalDomain(domain)
		if err != nil || canonical != domain || seen[domain] {
			return invalid()
		}
		seen[domain] = true
	}
	var exclusions []map[string]json.RawMessage
	if json.Unmarshal(body["recoveryExclusions"], &exclusions) != nil || exclusions == nil || len(exclusions) > 32 {
		return invalid()
	}
	for _, member := range exclusions {
		e, ok := enforcementUpdateExclusionDecode(member)
		if !ok {
			return invalid()
		}
		factor, err := identity.ParseCommandID(e.FactorID)
		if err != nil {
			return invalid()
		}
		exclusion, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: tenant, OrganizationID: request.OrganizationID, UserID: e.UserID,
			PolicyVersion: e.PolicyVersion, FactorID: factor, EnrollmentVersion: e.EnrollmentVersion, FactorAuthorityVersion: e.FactorAuthorityVersion})
		if err != nil {
			return invalid()
		}
		request.RecoveryExclusions = append(request.RecoveryExclusions, exclusion)
	}
	return request, nil
}

// enforcementUpdateExclusionWire is one declared recovery exclusion. Tenant
// comes from the trusted host and organization from the request.
type enforcementUpdateExclusionWire struct {
	UserID                 identity.UserID
	PolicyVersion          uint64
	FactorID               string
	EnrollmentVersion      uint64
	FactorAuthorityVersion uint64
}

// enforcementUpdateExclusionDecode accepts exactly the five named members,
// with no case alias or extra member.
func enforcementUpdateExclusionDecode(member map[string]json.RawMessage) (enforcementUpdateExclusionWire, bool) {
	var e enforcementUpdateExclusionWire
	var user string
	if len(member) != 5 || !providerUpdateString(member, "userID", &user, true) || !providerUpdateString(member, "factorID", &e.FactorID, true) ||
		json.Unmarshal(member["policyVersion"], &e.PolicyVersion) != nil || json.Unmarshal(member["enrollmentVersion"], &e.EnrollmentVersion) != nil ||
		json.Unmarshal(member["factorAuthorityVersion"], &e.FactorAuthorityVersion) != nil {
		return enforcementUpdateExclusionWire{}, false
	}
	e.UserID = identity.UserID(user)
	return e, true
}

func (h enforcementUpdateHTTP) execute(w http.ResponseWriter, r *http.Request, s enforcementUpdateHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	result, err := h.config.Owner.UpdateEnforcement(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !enforcementUpdateResultValid(s, result) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, enforcementUpdateResponse{result.PolicyVersion, result.Mode, result.VerifiedDomains,
		directoryCompletion{result.Completion.Binding.CommandID, "committed"}})
}

// enforcementUpdateResultValid accepts only this caller's own committed
// command for the request's organization, transition and domain set.
func enforcementUpdateResultValid(s enforcementUpdateHTTPState, result sso.EnforcementUpdateResult) bool {
	receipt := result.Completion
	if result.PolicyVersion != s.request.ExpectedVersion+1 || result.Mode != s.request.Mode.Name() ||
		!sso.SameEnforcementDomains(result.VerifiedDomains, s.request.VerifiedDomains) {
		return false
	}
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil {
		return false
	}
	binding, feature := receipt.Binding, receipt.Feature
	if feature.Operation.Owner != "sso" || binding.OperationID != enforcementUpdateOperation || binding.RecordID != string(s.request.OrganizationID) {
		return false
	}
	if binding.ActorKind != authorization.SubjectUser || binding.TenantID != s.browser.TenantID || binding.UserID != s.user || binding.ActorID != identity.ActorID(s.user) {
		return false
	}
	return feature.BeforeVersion == s.request.ExpectedVersion && feature.AfterVersion == result.PolicyVersion
}

type enforcementUpdateResponse struct {
	PolicyVersion   uint64              `json:"policyVersion"`
	Mode            string              `json:"mode"`
	VerifiedDomains []string            `json:"verifiedDomains"`
	Completion      directoryCompletion `json:"completion"`
}
