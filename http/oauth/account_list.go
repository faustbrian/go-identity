package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const accountListOperation = "identity.account.list"
const accountListPath = "/v1/account/list"

// Account and provider IDs are up to 128 bytes each. A full 100-row page
// must fit even when JSON expands each input byte to six for HTML escaping.
const accountListMaxBytes = 256 << 10

// AccountListService reads the authenticated subject's linked accounts under
// current policy. It must remain bounded and safe for concurrent calls.
type AccountListService interface {
	AccountList(context.Context, identity.AccountListRequest) (identity.AccountListResult, error)
}

// AccountListConfig selects only an HTTPS read of the original cookie user's
// accounts. The primary session reader, identity service, safe limiter and
// prompt clock are borrowed for the lifetime of the handler.
type AccountListConfig struct {
	Network         identityhttp.NetworkConfig
	Sessions        *session.SessionService
	Accounts        AccountListService
	Rate            *identityhttp.SafeRateLimiter
	Cookie          session.CookiePolicy
	PolicyRevision  authorization.Revision
	Now             func() time.Time
	MaximumDuration time.Duration
}

// Format omits the borrowed session and policy owners.
func (AccountListConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("oauthhttp.AccountListConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (AccountListConfig) MarshalJSON() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

// MarshalText refuses implicit runtime configuration export.
func (AccountListConfig) MarshalText() ([]byte, error) { return nil, identityhttp.ErrInvalidInput }

type accountListInput struct {
	facts      identityhttp.NetworkFacts
	credential session.Credential
	original   session.GetResult
	user       identity.UserID
}

type accountListRow struct {
	ID       identity.AccountID `json:"accountID"`
	Provider string             `json:"provider"`
	Version  uint64             `json:"version"`
}

type accountListFailure struct {
	status int
	code   string
	retry  time.Duration
}

func (e accountListFailure) Error() string { return e.code }

// NewAccountListFeature constructs the canonical linked-account GET and its
// OpenAPI contract. Selection performs no I/O. It exposes no actor/tenant
// selector, provider identifiers beyond the provider name, or credentials.
func NewAccountListFeature(c AccountListConfig) (identityhttp.Feature, error) {
	if !c.Sessions.Configured() || missing(c.Accounts) || !c.Rate.Configured() || c.PolicyRevision == 0 || c.Now == nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[accountListInput]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (accountListInput, error) {
			return decodeAccountList(r, network, decoder, cookie.Name)
		},
		Authenticate: c.authenticateAccountList,
		Admit:        c.admitAccountList,
		Handle:       c.serveAccountList,
		Reject:       rejectAccountList,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity", OperationID: accountListOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: accountListMaxBytes,
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = accountListWire(cookie.Name)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity", Operations: []identityhttp.OperationDescriptor{op}})
}

func decodeAccountList(r *http.Request, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, cookie string) (input accountListInput, err error) {
	if r.URL.Path != accountListPath || r.URL.EscapedPath() != accountListPath {
		return input, accountListFailure{status: 404, code: "not_found"}
	}
	if r.Method != http.MethodGet {
		return input, accountListFailure{status: 405, code: "method_not_allowed"}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || (r.Body != nil && r.Body != http.NoBody) {
		return input, identityhttp.ErrInvalidInput
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return input, identityhttp.ErrInvalidInput
	}
	input.facts, err = network.Resolve(r)
	if err != nil || input.facts.Realm() != identityhttp.RealmTenant || input.facts.Scheme() != "https" {
		return input, accountListFailure{status: 421, code: "misdirected_request"}
	}
	bearer, present, err := decoder.CookieBearer(r, cookie, identityhttp.HeaderOptional)
	if err != nil {
		return input, identityhttp.ErrInvalidInput
	}
	if !present {
		return input, identity.ForbiddenError{}
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return input, identityhttp.ErrInvalidInput
	}
	input.credential, err = session.NewCredential(session.CredentialCookie, token)
	return input, err
}

func (c AccountListConfig) authenticateAccountList(r *http.Request, input accountListInput) (accountListInput, error) {
	original, err := c.Sessions.Get(r.Context(), session.GetRequest{TenantID: input.facts.TenantID(), Credential: input.credential})
	if err != nil {
		return input, err
	}
	if original.ValidateAt(c.Now()) != nil {
		return input, identity.ForbiddenError{}
	}
	bindings, err := original.Session.Bindings()
	if err != nil || bindings.TenantID != input.facts.TenantID() || bindings.Authentication.Kind == session.AuthenticationAnonymous {
		return input, identity.ForbiddenError{}
	}
	input.original, input.user = original, bindings.UserID
	return input, nil
}

func (c AccountListConfig) admitAccountList(r *http.Request, input accountListInput) error {
	result, err := c.Rate.Admit(r.Context(), input.facts, accountListOperation, input.user)
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return accountListFailure{status: 429, code: "rate_limited", retry: result.RetryAfter}
	}
	if err != nil || !result.Allowed || input.original.ValidateAt(c.Now()) != nil {
		return identityhttp.ErrUnavailable
	}
	return nil
}

func (c AccountListConfig) serveAccountList(w http.ResponseWriter, r *http.Request, input accountListInput) {
	if input.original.ValidateAt(c.Now()) != nil {
		rejectAccountList(w, r, identityhttp.ErrUnavailable)
		return
	}
	tenant := input.facts.TenantID()
	caller := authorization.DecisionContext{
		PolicyRevision: c.PolicyRevision, CorrelationID: accountListOperation,
		Request: authorization.Request{
			Tenant: authorization.TenantID(tenant), Action: accountListOperation,
			Subject:  authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(input.user)},
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(input.user)},
		},
	}
	result, err := c.Accounts.AccountList(r.Context(), identity.AccountListRequest{TenantID: tenant, UserID: input.user, ActorScope: caller})
	if err != nil {
		rejectAccountList(w, r, err)
		return
	}
	rows, err := projectAccountList(result, tenant, input.user)
	if err != nil {
		rejectAccountList(w, r, err)
		return
	}
	body, err := json.Marshal(struct {
		Accounts []accountListRow `json:"accounts"`
	}{rows})
	if err != nil || len(body) > accountListMaxBytes || r.Context().Err() != nil || input.original.ValidateAt(c.Now()) != nil {
		rejectAccountList(w, r, identityhttp.ErrUnavailable)
		return
	}
	writeAccountList(w, http.StatusOK, body)
}

func projectAccountList(result identity.AccountListResult, tenant identity.TenantID, user identity.UserID) ([]accountListRow, error) {
	if result.Accounts == nil || len(result.Accounts) > 100 || result.NextCursor != "" {
		return nil, identityhttp.ErrUnavailable
	}
	rows := make([]accountListRow, 0, len(result.Accounts))
	var previous identity.AccountID
	for _, account := range result.Accounts {
		if account.TenantID != tenant || account.UserID != user || account.Version == 0 || account.ID <= previous {
			return nil, identityhttp.ErrUnavailable
		}
		if _, err := identity.ParseAccountID(string(account.ID)); err != nil {
			return nil, identityhttp.ErrUnavailable
		}
		if _, err := identity.ParseAccountID(account.Provider); err != nil {
			return nil, identityhttp.ErrUnavailable
		}
		rows = append(rows, accountListRow{ID: account.ID, Provider: account.Provider, Version: account.Version})
		previous = account.ID
	}
	return rows, nil
}

func rejectAccountList(w http.ResponseWriter, _ *http.Request, err error) {
	failure, known := errors.AsType[accountListFailure](err)
	if !known {
		failure = accountListFailure{status: 503, code: "unavailable"}
		if _, denied := errors.AsType[identity.ForbiddenError](err); denied {
			failure = accountListFailure{status: 403, code: "denied"}
		} else if errors.Is(err, identityhttp.ErrInvalidInput) {
			failure = accountListFailure{status: 400, code: "invalid_request"}
		}
	}
	if failure.status == 405 {
		w.Header().Set("Allow", http.MethodGet)
	}
	if failure.retry > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(int64((min(failure.retry, time.Hour)+time.Second-1)/time.Second), 10))
	}
	writeAccountList(w, failure.status, []byte(`{"error":"`+failure.code+`"}`))
}

func writeAccountList(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
