package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const providerInfoOperation = "identity.account.provider-info"
const providerInfoPath = "/v1/account/provider-info"

// ProviderInfoInput conveys the original cookie and trusted subject scope to
// the native owner. Only Account is selected by the client.
type ProviderInfoInput struct {
	TenantID identity.TenantID
	Account  identity.AccountID
	Session  auth.BearerCredential
	Caller   authorization.DecisionContext
}

// Format omits the original credential and subject.
func (ProviderInfoInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderInfoInput(redacted)"))
}

// MarshalJSON refuses implicit export of browser custody.
func (ProviderInfoInput) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// MarshalText refuses implicit export of browser custody.
func (ProviderInfoInput) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// ProviderInfoResult is the authorized stored profile and token version. The
// token version is not an account version, credential, or refresh entitlement.
type ProviderInfoResult struct {
	ProviderID      string `json:"providerID"`
	ProviderSubject string `json:"providerSubject"`
	TokenVersion    uint64 `json:"tokenVersion"`
}

// Format omits the provider subject from diagnostic formatting.
func (ProviderInfoResult) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderInfoResult(redacted)"))
}

// ProviderInfoService must authenticate the original cookie and enforce
// current account ownership and disclosure policy through the native owner.
type ProviderInfoService interface {
	ReadProviderInfo(context.Context, ProviderInfoInput) (ProviderInfoResult, error)
}

// ProviderInfoConfig selects one configured provider and original cookie
// profile. The borrowed service, reader, limiter, and clock must be bounded
// and concurrency-safe, and the service must belong to the same provider.
type ProviderInfoConfig struct {
	Network         identityhttp.NetworkConfig
	ProviderID      string
	Service         ProviderInfoService
	Sessions        *session.SessionService
	Rate            *identityhttp.AuthRateLimiter
	Cookie          session.CookiePolicy
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format omits borrowed owners and deployment policy.
func (ProviderInfoConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.ProviderInfoConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ProviderInfoConfig) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// MarshalText refuses implicit runtime configuration export.
func (ProviderInfoConfig) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

type providerInfoState struct {
	facts   identityhttp.NetworkFacts
	request ProviderInfoInput
	session session.GetResult
}

func newProviderInfoOperation(c ProviderInfoConfig) (identityhttp.OperationDescriptor, error) {
	if !c.Sessions.Configured() || !c.Rate.Configured() || missing(c.Service) || c.PolicyRevision == 0 || c.Now == nil || len(c.ProviderID) > 64 {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	if _, err := identity.ParseAccountID(c.ProviderID); err != nil {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[providerInfoState]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (providerInfoState, error) {
			return decodeProviderInfo(r, network, decoder, cookie.Name)
		},
		Authenticate: c.authenticateInfo,
		Admit: func(_ *http.Request, s providerInfoState) error {
			if s.session.ValidateAt(c.Now()) != nil {
				return identity.ForbiddenError{}
			}
			return nil
		},
		Handle: c.serveInfo,
		Reject: rejectProviderInfo,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: providerInfoOperation, Handler: h, MaximumSerializedBytes: 8192,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone},
	})
	if err == nil {
		op.Wire = providerInfoWire(cookie.Name)
	}
	return op, err
}

func decodeProviderInfo(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, cookie string) (s providerInfoState, err error) {
	if r.Method != http.MethodGet || r.URL.Path != providerInfoPath || r.URL.EscapedPath() != providerInfoPath ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || (r.Body != nil && r.Body != http.NoBody) {
		return s, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	query, err := decoder.Query(r)
	if err != nil || len(query) != 1 || len(query["accountID"]) != 1 {
		return s, identityhttp.ErrInvalidInput
	}
	account, err := identity.ParseAccountID(query["accountID"][0])
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	s.facts, err = network.Resolve(r)
	if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" {
		return s, identity.ForbiddenError{}
	}
	bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return s, identityhttp.ErrInvalidInput
	}
	if !present {
		return s, identity.ForbiddenError{}
	}
	s.request = ProviderInfoInput{TenantID: s.facts.TenantID(), Account: account, Session: bearer}
	return s, nil
}

func (c ProviderInfoConfig) authenticateInfo(r *http.Request, s providerInfoState) (providerInfoState, error) {
	budget, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, providerInfoOperation, c.ProviderID)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return s, providerRateFailure{retry: budget.RetryAfter}
	}
	if err != nil || !budget.Allowed {
		return s, identityhttp.ErrRateUnavailable
	}
	token, err := session.ParseToken(s.request.Session.Token())
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return s, identity.ForbiddenError{}
	}
	s.session, err = c.Sessions.Get(r.Context(), session.GetRequest{TenantID: s.request.TenantID, Credential: credential})
	if err != nil {
		return s, err
	}
	now := c.Now()
	if s.session.ValidateAt(now) != nil {
		return s, identity.ForbiddenError{}
	}
	b, err := s.session.Session.Bindings()
	if err != nil || b.TenantID != s.request.TenantID || b.Authentication.Kind == session.AuthenticationAnonymous {
		return s, identity.ForbiddenError{}
	}
	s.request.Caller = authorization.DecisionContext{PolicyRevision: c.PolicyRevision, Request: authorization.Request{
		Tenant: authorization.TenantID(s.request.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)},
		Action: providerInfoOperation, Resource: authorization.Resource{Type: "identity.account", ID: authorization.ResourceID(s.request.Account)},
		Environment: authorization.Environment{Time: now.UTC()},
	}}
	return s, nil
}

func (c ProviderInfoConfig) serveInfo(w http.ResponseWriter, r *http.Request, s providerInfoState) {
	result, err := c.Service.ReadProviderInfo(r.Context(), s.request)
	if r.Context().Err() != nil || s.session.ValidateAt(c.Now()) != nil {
		rejectProviderInfo(w, r, identityhttp.ErrUnavailable)
		return
	}
	if err != nil {
		rejectProviderInfo(w, r, err)
		return
	}
	if result.ProviderID != c.ProviderID || result.TokenVersion == 0 || !validProviderInfoSubject(result.ProviderSubject) {
		rejectProviderInfo(w, r, identityhttp.ErrUnavailable)
		return
	}
	writeProviderAccountJSON(w, http.StatusOK, result)
}

func validProviderInfoSubject(subject string) bool {
	if len(subject) == 0 || len(subject) > 512 || !utf8.ValidString(subject) {
		return false
	}
	for _, r := range subject {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func rejectProviderInfo(w http.ResponseWriter, _ *http.Request, err error) {
	status, code := http.StatusServiceUnavailable, "unavailable"
	if limited, ok := errors.AsType[providerRateFailure](err); ok {
		status, code = http.StatusTooManyRequests, "rate_limited"
		retry := min(max(limited.retry, time.Second), time.Hour)
		w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
	} else if _, ok := errors.AsType[identity.ForbiddenError](err); ok {
		status, code = http.StatusForbidden, "denied"
	} else if errors.Is(err, identityhttp.ErrInvalidInput) {
		status, code = http.StatusBadRequest, "invalid_request"
	}
	writeProviderAccountJSON(w, status, struct {
		Error string `json:"error"`
	}{code})
}

func providerInfoWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(max int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": max}
	}
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	result := object([]string{"providerID", "providerSubject", "tokenVersion"}, map[string]any{
		"providerID": text(64), "providerSubject": text(512), "tokenVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)},
	})
	responses := map[string]any{"200": response("Authorized stored provider identity and token version; never credentials.", result)}
	for status, code := range map[string]string{"400": "invalid_request", "403": "denied", "429": "rate_limited", "503": "unavailable"} {
		responses[status] = response("No provider metadata returned.", object([]string{"error"}, map[string]any{"error": map[string]any{"const": code}}))
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const schemeName = "ProviderInfoSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": providerInfoOperation,
		"description": "Read an owned provider account under the current cookie and native disclosure policy. Token version may select a refresh attempt but grants no refresh authority.",
		"parameters":  []any{map[string]any{"name": "accountID", "in": "query", "required": true, "schema": text(128)}},
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
