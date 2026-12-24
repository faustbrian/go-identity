package ssohttp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const domainChallengeOperation = "identity.sso.domain-challenge"
const domainVerificationOperation = "identity.sso.domain-verify"

// DomainBrowser carries original same-origin cookie/synchronizer custody and
// resolver-owned tenant/network facts. It is not authenticated native authority.
type DomainBrowser = ProviderUpdateBrowser

// DomainVerificationOwner must select the actual native provider-bound issuer
// and Organization keyed proof consumer. Current browser/CSRF, org:sso-write,
// original grant, current selected claim/provider/version and final Work fences
// remain mandatory. Historical keyed retries recover without DNS or execution.
// Owners must support bounded concurrent calls and outlive the handler.
type DomainVerificationOwner interface {
	ChallengeDomain(context.Context, DomainBrowser, sso.NativeDomainChallengeRequest) (sso.NativeDomainChallengeResult, error)
	VerifyDomain(context.Context, DomainBrowser, sso.NativeDomainVerificationRequest) (organization.DomainEvidenceResult, error)
}

type DomainChallengeAdminRate interface {
	Configured() bool
	AdmitSSODomainChallenge(context.Context, identityhttp.NetworkFacts, string, identity.UserID) (time.Duration, error)
}

type DomainVerificationProviderRate interface {
	Configured() bool
	AdmitProviderIP(context.Context, identityhttp.NetworkFacts, string, string) (identityhttp.AuthRateResult, error)
}

// DomainVerificationConfig explicitly selects initial DNS issuance and keyed
// verification for one installed provider/organization. AdminRate and ProviderRate
// are separate canonical shared budgets. This profile has no OAuth transaction,
// exchange, external input observer, bearer/Referer fallback or implicit route.
type DomainVerificationConfig struct {
	Network                    identityhttp.NetworkConfig
	TrustedOrigins             []identityhttp.Origin
	Cookie                     session.CookiePolicy
	Sessions                   *session.SessionService
	Owner                      DomainVerificationOwner
	AdminRate                  DomainChallengeAdminRate
	ProviderRate               DomainVerificationProviderRate
	ProviderID, OrganizationID string
	Now                        func() time.Time
	MaximumDuration            time.Duration
}

type domainHTTP struct {
	config                  DomainVerificationConfig
	network                 *identityhttp.NetworkResolver
	decoder                 *identityhttp.RequestDecoder
	csrf                    *identityhttp.CSRFDecoder
	cookie, operation, path string
}
type domainHTTPState struct {
	facts      identityhttp.NetworkFacts
	browser    DomainBrowser
	credential session.Credential
	read       session.GetResult
	user       identity.UserID
	request    sso.NativeDomainVerificationRequest
}

// NewDomainVerificationFeature opts into exactly the two canonical initial
// domain-proof operations, for the DNS TXT and HTTPS well-known methods.
// Construction performs no observation, provider exchange or native mutation.
// Challenge forbids an idempotency key; verification requires one.
func NewDomainVerificationFeature(c DomainVerificationConfig) (identityhttp.Feature, error) {
	invalid := func() (identityhttp.Feature, error) { return identityhttp.Feature{}, identityhttp.ErrInvalidInput }
	if c.Network.Limits.MaximumFields < 8 || !c.Sessions.Configured() || !configuredOwner(c.Owner) || !configuredOwner(c.AdminRate) || !c.AdminRate.Configured() || !configuredOwner(c.ProviderRate) || !c.ProviderRate.Configured() || !directoryProviderID(sso.ProviderID(c.ProviderID)) || !directoryProviderID(sso.ProviderID(c.OrganizationID)) || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second {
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
	var operations []identityhttp.OperationDescriptor
	for _, selected := range []struct{ id, path string }{{domainChallengeOperation, "/v1/sso/domain-challenge"}, {domainVerificationOperation, "/v1/sso/domain-verify"}} {
		h := domainHTTP{config: c, network: network, decoder: decoder, csrf: csrf, cookie: cookie.Name, operation: selected.id, path: selected.path}
		handler, err := h.pipeline()
		if err != nil {
			return invalid()
		}
		// #nosec G101 -- CSRF header name and policy, not a credential.
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "sso", OperationID: selected.id, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: providerUpdateCSRFMaximumAge, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
		if err != nil {
			return invalid()
		}
		op.Wire = domainVerificationWire(cookie.Name, selected.id)
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "sso", Operations: operations})
}

func (h domainHTTP) pipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[domainHTTPState]{MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decode,
		Authenticate: func(r *http.Request, s domainHTTPState) (domainHTTPState, error) {
			// Provider/IP admission precedes session lookup. A proof command is not
			// an OAuth transaction, so no fabricated transaction budget is selected.
			if h.operation == domainVerificationOperation {
				decision, err := h.config.ProviderRate.AdmitProviderIP(r.Context(), s.facts, h.operation, h.config.ProviderID)
				if errors.Is(err, identityhttp.ErrRateLimited) {
					return s, discoveryRateDenial{retry: decision.RetryAfter}
				}
				if err != nil || !decision.Allowed {
					return s, sso.ErrUnavailable
				}
			}
			read, err := h.config.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.browser.TenantID, Credential: s.credential})
			if err != nil {
				return s, sso.ErrUnavailable
			}
			bound, err := read.Session.Bindings()
			if err != nil || bound.TenantID != s.browser.TenantID || read.ValidateAt(h.config.Now()) != nil || read.Session.CSRFState() == (session.CSRFState{}) || !h.config.Now().Before(bound.IssuedAt.Add(providerUpdateCSRFMaximumAge)) {
				return s, sso.ErrForbidden
			}
			s.read, s.user = read, bound.UserID
			return s, nil
		},
		Admit: func(r *http.Request, s domainHTTPState) error {
			if h.operation == domainChallengeOperation {
				retry, err := h.config.AdminRate.AdmitSSODomainChallenge(r.Context(), s.facts, h.operation, s.user)
				if errors.Is(err, identityhttp.ErrRateLimited) {
					return discoveryRateDenial{retry: retry}
				}
				if err != nil {
					return sso.ErrUnavailable
				}
			}
			if s.read.ValidateAt(h.config.Now()) != nil {
				return sso.ErrForbidden
			}
			return nil
		}, Handle: h.execute})
}

func (h domainHTTP) decode(r *http.Request) (domainHTTPState, error) {
	var s domainHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != h.path || r.URL.EscapedPath() != h.path || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return s, identityhttp.ErrInvalidInput
	}
	facts, err := h.network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !discoveryHeadersAllowed(r, facts) {
		return s, sso.ErrForbidden
	}
	if _, _, err := h.decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	keyPolicy := identityhttp.HeaderForbidden
	if h.operation == domainVerificationOperation {
		keyPolicy = identityhttp.HeaderRequired
	}
	key, _, err := h.decoder.IdempotencyKey(r, keyPolicy)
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
	s.browser = DomainBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	want := 7
	if h.operation == domainVerificationOperation {
		want++
	}
	input := &s.request
	if len(body) != want || json.Unmarshal(body["providerID"], &input.ProviderID) != nil || json.Unmarshal(body["providerVersion"], &input.ProviderVersion) != nil || json.Unmarshal(body["claimID"], &input.ClaimID) != nil || json.Unmarshal(body["domain"], &input.Domain) != nil || json.Unmarshal(body["expectedOwnershipVersion"], &input.OwnershipVersion) != nil || json.Unmarshal(body["claimVersion"], &input.ClaimVersion) != nil {
		return s, identityhttp.ErrInvalidInput
	}
	var method string
	if json.Unmarshal(body["method"], &method) != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if input.Method = domainHTTPMethod(method); input.Method == sso.DomainProofMethodInvalid {
		return s, identityhttp.ErrInvalidInput
	}
	if input.ProviderID != h.config.ProviderID {
		return s, sso.ErrForbidden
	}
	domain, err := organization.CanonicalDomain(input.Domain)
	if err != nil || domain != input.Domain || !directoryProviderID(sso.ProviderID(input.ClaimID)) || input.ProviderVersion == 0 || input.ProviderVersion == math.MaxUint64 || input.OwnershipVersion == 0 || input.OwnershipVersion == math.MaxUint64 || input.ClaimVersion != 1 {
		return s, identityhttp.ErrInvalidInput
	}
	if h.operation == domainVerificationOperation && (json.Unmarshal(body["challengeVersion"], &input.Generation) != nil || input.Generation == 0) {
		return s, identityhttp.ErrInvalidInput
	}
	input.Key = key
	return s, nil
}

func (h domainHTTP) execute(w http.ResponseWriter, r *http.Request, s domainHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	if h.operation == domainChallengeOperation {
		out, err := h.config.Owner.ChallengeDomain(r.Context(), s.browser, sso.NativeDomainChallengeRequest{ProviderID: s.request.ProviderID, ProviderVersion: s.request.ProviderVersion, ClaimID: s.request.ClaimID, Domain: s.request.Domain, OwnershipVersion: s.request.OwnershipVersion, ClaimVersion: s.request.ClaimVersion, Method: s.request.Method})
		if err != nil {
			writeSigninError(w, r, err)
			return
		}
		p := out.Publication
		value := strings.TrimPrefix(p.Value, "golib-sso=")
		decoded, decodeErr := hex.DecodeString(value)
		if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !domainHTTPCompletionValid(s, out.Completion, domainChallengeOperation, s.request.ClaimID) || out.Completion.Feature.BeforeVersion != 0 || out.Completion.Feature.AfterVersion != 1 || p.ProviderID != h.config.ProviderID || p.ProviderVersion != s.request.ProviderVersion || p.ClaimID != s.request.ClaimID || p.Domain != s.request.Domain || p.ClaimVersion != s.request.ClaimVersion || p.OwnershipVersion != s.request.OwnershipVersion || p.Generation != 1 || p.Method != s.request.Method || p.Owner != domainHTTPOwner(p.Method, p.Domain) || !strings.HasPrefix(p.Value, "golib-sso=") || decodeErr != nil || len(value) != 64 || len(decoded) != 32 || strings.ToLower(value) != value || p.IssuedAt.IsZero() || !p.ExpiresAt.After(p.IssuedAt) || !h.config.Now().Before(p.ExpiresAt) {
			writeSigninError(w, r, sso.ErrUnavailable)
			return
		}
		writeDiscoveryJSON(w, http.StatusOK, map[string]any{"providerID": p.ProviderID, "providerVersion": p.ProviderVersion, "claimID": p.ClaimID, "domain": p.Domain, "ownershipVersion": p.OwnershipVersion, "claimVersion": p.ClaimVersion, "challengeVersion": p.Generation, "method": domainHTTPMethodName(p.Method), "owner": p.Owner, "value": p.Value, "issuedAt": p.IssuedAt, "expiresAt": p.ExpiresAt, "completion": directoryCompletion{CommandID: out.Completion.Binding.CommandID, Outcome: "committed"}})
		return
	}
	out, err := h.config.Owner.VerifyDomain(r.Context(), s.browser, s.request)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	p := out.Proof
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || !domainHTTPCompletionValid(s, out.Receipt, string(organization.ApplyDomainProof), h.config.OrganizationID) || out.Receipt.Feature.BeforeVersion != s.request.OwnershipVersion || out.Receipt.Feature.AfterVersion != s.request.OwnershipVersion+1 || p.TenantID != s.browser.TenantID || string(p.OrganizationID) != h.config.OrganizationID || string(p.ClaimID) != s.request.ClaimID || p.Domain != s.request.Domain || p.ClaimVersion != s.request.ClaimVersion || p.ProofVersion != 1 || p.Revoked || p.Method != domainHTTPProofMethod(s.request.Method) || p.ObservedAt.IsZero() || !p.ExpiresAt.After(p.ObservedAt) {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	// This is the committed original snapshot, including on historical keyed
	// recovery. Its expiry is not renewed and it grants no current SSO routing.
	writeDiscoveryJSON(w, http.StatusOK, map[string]any{"providerID": s.request.ProviderID, "providerVersion": s.request.ProviderVersion, "claimID": p.ClaimID, "domain": p.Domain, "claimVersion": p.ClaimVersion, "challengeVersion": s.request.Generation, "proofVersion": p.ProofVersion, "method": domainHTTPMethodName(s.request.Method), "observedAt": p.ObservedAt, "expiresAt": p.ExpiresAt, "completion": directoryCompletion{CommandID: out.Receipt.Binding.CommandID, Outcome: "committed"}})
}

func domainHTTPCompletionValid(s domainHTTPState, result identity.CommandResult, operation, record string) bool {
	b := result.Binding
	return result.Validate() == nil && result.Outcome == identity.CommitOutcomeCommitted && result.Feature != nil && b.TenantID == s.browser.TenantID && b.UserID == s.user && b.ActorID == identity.ActorID(s.user) && b.ActorKind == authorization.SubjectUser && b.OperationID == operation && result.Feature.Operation.OperationID == operation && b.RecordID == record
}

// The wire names of the two domain-proof methods. Any other value is refused.
const (
	domainHTTPMethodDNS   = "dns-txt"
	domainHTTPMethodHTTPS = "https-well-known"
)

func domainHTTPMethod(name string) sso.DomainProofMethod {
	switch name {
	case domainHTTPMethodDNS:
		return sso.DomainProofDNS
	case domainHTTPMethodHTTPS:
		return sso.DomainProofHTTPS
	default:
		return sso.DomainProofMethodInvalid
	}
}

func domainHTTPMethodName(method sso.DomainProofMethod) string {
	if method == sso.DomainProofHTTPS {
		return domainHTTPMethodHTTPS
	}
	return domainHTTPMethodDNS
}

// domainHTTPOwner is where the challenge must be published: the TXT record
// name for DNS, the exact well-known URL for HTTPS.
func domainHTTPOwner(method sso.DomainProofMethod, domain string) string {
	if method == sso.DomainProofHTTPS {
		return "https://" + domain + "/.well-known/golib-sso"
	}
	return "_golib-sso." + domain + "."
}

func domainHTTPProofMethod(method sso.DomainProofMethod) organization.DomainMethod {
	if method == sso.DomainProofHTTPS {
		return organization.DomainHTTPS
	}
	return organization.DomainDNS
}
