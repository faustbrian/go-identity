package ssohttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const (
	enforcementRecoveryExclusionOperation = "identity.sso.enforcement.recovery-exclusion"
	enforcementRecoveryExclusionPath      = "/v1/sso/enforcement/recovery-exclusion"
)

// EnforcementRecoveryExclusion is the caller's own derived recovery
// exclusion: identifiers and versions only, never a factor secret. A
// required-mode update declares it with policyVersion = expectedVersion + 1.
type EnforcementRecoveryExclusion struct {
	UserID                 identity.UserID
	FactorID               identity.CommandID
	EnrollmentVersion      uint64
	FactorAuthorityVersion uint64
}

// EnforcementRecoveryExclusionOwner derives the authenticated administrator's
// own exclusion under the same fresh org:sso-enforce activation admission as
// a required-mode update. It receives no user selector and must never return
// another user's record. Calls must honor ctx and support concurrency.
type EnforcementRecoveryExclusionOwner interface {
	ObserveRecoveryExclusion(context.Context, EnforcementUpdateBrowser, organization.ID) (EnforcementRecoveryExclusion, error)
}

type enforcementRecoveryExclusionHTTPState struct {
	facts        identityhttp.NetworkFacts
	browser      EnforcementUpdateBrowser
	credential   session.Credential
	read         session.GetResult
	user         identity.UserID
	organization organization.ID
}

func (h enforcementUpdateHTTP) recoveryExclusionPipeline() (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[enforcementRecoveryExclusionHTTPState]{
		MaximumDuration: h.config.MaximumDuration, Reject: writeSigninError, Decode: h.decodeRecoveryExclusion,
		Authenticate: func(r *http.Request, s enforcementRecoveryExclusionHTTPState) (enforcementRecoveryExclusionHTTPState, error) {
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
		Admit: func(r *http.Request, s enforcementRecoveryExclusionHTTPState) error {
			retry, err := h.config.AdminRate.AdmitEnforcementUpdate(r.Context(), s.facts, enforcementRecoveryExclusionOperation, s.user)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return discoveryRateDenial{retry: retry}
			}
			if err != nil || s.read.ValidateAt(h.config.Now()) != nil {
				return sso.ErrUnavailable
			}
			return nil
		},
		Handle: h.executeRecoveryExclusion,
	})
}

func (h enforcementUpdateHTTP) decodeRecoveryExclusion(r *http.Request) (enforcementRecoveryExclusionHTTPState, error) {
	var s enforcementRecoveryExclusionHTTPState
	if r.URL == nil || r.Method != http.MethodPost || r.URL.Path != enforcementRecoveryExclusionPath || r.URL.EscapedPath() != enforcementRecoveryExclusionPath ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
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
	s.browser = EnforcementUpdateBrowser{TenantID: facts.TenantID(), Network: facts.ClientIP(), Cookie: cookie}
	s.browser.CSRF, _, err = identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return s, sso.ErrForbidden
	}
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	var organizationID string
	if len(body) != 1 || !providerUpdateString(body, "organizationID", &organizationID, true) || !directoryProviderID(sso.ProviderID(organizationID)) {
		return s, identityhttp.ErrInvalidInput
	}
	s.organization = organization.ID(organizationID)
	return s, nil
}

func (h enforcementUpdateHTTP) executeRecoveryExclusion(w http.ResponseWriter, r *http.Request, s enforcementRecoveryExclusionHTTPState) {
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	exclusion, err := h.config.Exclusions.ObserveRecoveryExclusion(r.Context(), s.browser, s.organization)
	if err != nil {
		writeSigninError(w, r, err)
		return
	}
	// Only the authenticated caller's own record is ever disclosed.
	if r.Context().Err() != nil || s.read.ValidateAt(h.config.Now()) != nil || exclusion.UserID != s.user || exclusion.EnrollmentVersion == 0 ||
		exclusion.FactorAuthorityVersion == 0 {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	if _, err := identity.ParseCommandID(string(exclusion.FactorID)); err != nil {
		writeSigninError(w, r, sso.ErrUnavailable)
		return
	}
	writeDiscoveryJSON(w, http.StatusOK, enforcementRecoveryExclusionResponse{exclusion.UserID, string(exclusion.FactorID), exclusion.EnrollmentVersion, exclusion.FactorAuthorityVersion})
}

type enforcementRecoveryExclusionResponse struct {
	UserID                 identity.UserID `json:"userID"`
	FactorID               string          `json:"factorID"`
	EnrollmentVersion      uint64          `json:"enrollmentVersion"`
	FactorAuthorityVersion uint64          `json:"factorAuthorityVersion"`
}

func enforcementRecoveryExclusionWire() *identityhttp.WireOperation {
	const body = `{"type":"object","additionalProperties":false,"required":["organizationID"],"properties":{"organizationID":` + directoryWireProvider + `}}`
	const result = `{"type":"object","additionalProperties":false,"required":["userID","factorID","enrollmentVersion","factorAuthorityVersion"],"properties":{"userID":` + directoryWireProvider + `,"factorID":{"type":"string","minLength":22,"maxLength":22},"enrollmentVersion":` + directoryWireVersion + `,"factorAuthorityVersion":` + directoryWireVersion + `}}`
	definition, err := json.Marshal(map[string]any{
		"operationId": enforcementRecoveryExclusionOperation,
		"summary":     "Read the caller's own SSO enforcement recovery exclusion",
		"description": "Requires the original same-origin session cookie and synchronizer, fresh native org:sso-enforce authority and the shared admin quota; Idempotency-Key is forbidden. Returns only the authenticated administrator's own derived recovery exclusion, never another user's, with identifiers and versions and no factor secret. Declare it on a required-mode identity.sso.enforcement.update with policyVersion = expectedVersion + 1. POST because same-origin browser GETs carry no Origin. Changes nothing.",
		"security":    json.RawMessage(`[{"SSOEnforcementUpdateSession":[],"SSOEnforcementUpdateCSRF":[]}]`),
		"requestBody": json.RawMessage(`{"required":true,"content":{"application/json":{"schema":` + body + `}}}`),
		"responses": map[string]json.RawMessage{
			"200": json.RawMessage(`{"description":"The caller's own derived recovery exclusion.","content":{"application/json":{"schema":` + result + `}}}`),
			"400": json.RawMessage(`{"description":"Invalid request."}`),
			"403": json.RawMessage(`{"description":"Cookie, origin, CSRF, organization, fresh native authorization or recovery readiness denied."}`),
			"429": json.RawMessage(`{"description":"Shared administrative quota exhausted.","headers":{"Retry-After":{"schema":{"type":"integer","minimum":1}}}}`),
			"503": json.RawMessage(`{"description":"Current authority unavailable; no record."}`),
		},
	})
	if err != nil {
		return &identityhttp.WireOperation{}
	}
	// The security schemes are the enforcement update's, declared once by the
	// operation this read always ships beside.
	return &identityhttp.WireOperation{Definition: definition}
}
