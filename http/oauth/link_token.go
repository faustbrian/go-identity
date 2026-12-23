package oauthhttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// LinkTokenConfig selects direct-token account linking for one generic OIDC
// provider whose signed-in platform clients present provider ID tokens.
// Source and Complete are borrowed concurrency-safe native owners: Source
// attributes the original token-mode link transaction and Complete links
// after one-use state reservation. Cookie is the session cookie that started
// the transaction; the request also carries its X-CSRF-Token. Rate is the
// shared provider owner. MaximumDuration is 1ms..30s. Construction performs
// no IO and snapshots slices.
type LinkTokenConfig struct {
	Network           identityhttp.NetworkConfig
	Provider          oauth.ProviderProfile
	Source            CallbackService
	Complete          oauth.LinkTokenCompleter
	Rate              *identityhttp.AuthRateLimiter
	Cookie            session.CookiePolicy
	Origin            identityhttp.Origin
	CallbackAllowlist []string
	Now               func() time.Time
	MaximumDuration   time.Duration
}

// Format redacts borrowed owners.
func (LinkTokenConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.LinkTokenConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime composition export.
func (LinkTokenConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit runtime composition export.
func (LinkTokenConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type linkTokenState struct {
	facts   identityhttp.NetworkFacts
	request oauth.LinkTokenRequest
	source  oauth.CallbackRateContext
}

func (linkTokenState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.linkTokenState(redacted)"))
}

const linkTokenOperation = "identity.account.link-token"

func newLinkTokenOperation(c LinkTokenConfig) (identityhttp.OperationDescriptor, error) {
	handler, err := NewLinkTokenHandler(c)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/oauth", OperationID: linkTokenOperation, Handler: handler, MaximumSerializedBytes: 16384,
		// #nosec G101 -- CSRF header name and policy, not a credential.
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = wireLinkToken(c)
	return op, nil
}

// NewLinkTokenHandler selects only POST /v1/account/link-token. It requires
// exact HTTPS tenant and Origin, the session cookie, its X-CSRF-Token, exactly
// one Idempotency-Key and closed bounded JSON {state, idToken, audience}. The
// key and token replay the original outcome; another key or token for a
// consumed transaction is 409 replayed. No query, nonce, user or callback
// alternatives are accepted. Provider/IP admission precedes
// native attribution and per-transaction admission; the native owner links
// after one-use state reservation. A committed link returns 200 with the
// linked account; replay, refusal and collision are redacted and no-store.
func NewLinkTokenHandler(c LinkTokenConfig) (http.Handler, error) {
	if missing(c.Source) || missing(c.Complete) || !c.Rate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	c.CallbackAllowlist = slices.Clone(c.CallbackAllowlist)
	if c.Provider.ValidateQueryCallback() != nil || c.Provider.GoogleAccounts || c.Provider.RedirectURI != string(c.Origin)+"/v1/oauth/callback" || len(c.CallbackAllowlist) == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return nil, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return nil, err
	}
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[linkTokenState]{MaximumDuration: c.MaximumDuration, Reject: linkTokenReject,
		Decode: func(r *http.Request) (s linkTokenState, err error) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/account/link-token" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
				return s, identity.ForbiddenError{}
			}
			key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			bearer, present, err := decoder.CookieBearer(r, cookie.Name, identityhttp.HeaderRequired)
			if err != nil || !present {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := session.ParseToken(bearer.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			csrfToken, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
			if err != nil {
				return s, identity.ForbiddenError{}
			}
			state, token, audience, err := signinTokenJSON(decoder, r, c.Provider.MaxTokenBytes)
			if err != nil {
				return s, err
			}
			s.request = oauth.LinkTokenRequest{TenantID: s.facts.TenantID(), Provider: oauth.ProviderID(c.Provider.ID), State: state, Credential: oauth.TokenCredential{IDToken: token, Audience: audience}, IdempotencyKey: key, Session: bearer, CSRFToken: csrfToken, Origin: string(c.Origin), Network: s.facts.ClientIP().String()}
			return s, s.request.Validate()
		},
		Authenticate: func(r *http.Request, s linkTokenState) (linkTokenState, error) {
			admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, linkTokenOperation, c.Provider.ID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return s, providerRateFailure{retry: admission.RetryAfter}
			}
			if err != nil {
				return s, err
			}
			if !admission.Allowed {
				return s, identityhttp.ErrRateUnavailable
			}
			callback, err := oauth.NewTokenCallback(c.Provider, s.request.State)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			defer callback.Destroy()
			s.source, err = c.Source.CallbackRateSource(r.Context(), oauth.CallbackRequest{Callback: callback, TenantID: s.request.TenantID, Session: s.request.Session, Origin: s.request.Origin, Network: s.request.Network})
			return s, err
		},
		Admit: func(r *http.Request, s linkTokenState) error {
			if s.source.ProviderID != c.Provider.ID {
				return identity.ForbiddenError{}
			}
			admission, err := c.Rate.AdmitProviderTransaction(r.Context(), s.facts, linkTokenOperation, s.source.ProviderID, s.source.TransactionID, s.source.Lifetime)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return providerRateFailure{retry: admission.RetryAfter}
			}
			if err == nil && !admission.Allowed {
				return identityhttp.ErrRateUnavailable
			}
			return err
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s linkTokenState) {
			defer clear(s.request.Credential.IDToken)
			out, err := c.Complete.LinkToken(r.Context(), s.request)
			if err != nil {
				linkTokenReject(w, r, err)
				return
			}
			linked, ok := out.Outcome.Identity()
			callback, redirected := out.Outcome.RedirectURI()
			if _, err := oauth.NewValidatedCallbackURL(callback.String(), c.CallbackAllowlist); err != nil || !ok || !redirected || out.Outcome.Denied() || linked.Outcome != "link" || linked.ProviderID != c.Provider.ID || r.Context().Err() != nil {
				linkTokenReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			wire, err := json.Marshal(struct {
				Status    string `json:"status"`
				AccountID string `json:"accountID"`
			}{"linked", string(linked.AccountID)})
			if err != nil {
				linkTokenReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(append(wire, '\n'))
		},
	})
}

func linkTokenReject(w http.ResponseWriter, _ *http.Request, cause error) {
	status, code := http.StatusServiceUnavailable, "unavailable"
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var proofDenied identity.ProofDeniedError
	var conflict identity.ConflictError
	var native *oauth.Error
	var replayed oauth.LinkTokenReplayedError
	var limited providerRateFailure
	switch {
	case errors.As(cause, &replayed):
		status, code = http.StatusConflict, "replayed"
	case errors.As(cause, &limited):
		status, code = http.StatusTooManyRequests, "rate_limited"
		retry := min(max(limited.retry, time.Second), time.Hour)
		w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
	case errors.Is(cause, identityhttp.ErrInvalidInput), errors.As(cause, &invalid):
		status, code = http.StatusBadRequest, "invalid_request"
	case errors.As(cause, &forbidden), errors.As(cause, &proofDenied):
		status, code = http.StatusForbidden, "denied"
	case errors.As(cause, &conflict):
		status, code = http.StatusConflict, "conflict"
	case errors.Is(cause, identityhttp.ErrRateLimited):
		status, code = http.StatusTooManyRequests, "rate_limited"
	case errors.As(cause, &native):
		if native.Kind() == oauth.InvalidInput {
			status, code = http.StatusBadRequest, "invalid_request"
		} else if native.Kind() == oauth.InvalidProof || native.Kind() == oauth.Refused {
			status, code = http.StatusForbidden, "denied"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{code})
}
