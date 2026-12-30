package oauthhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// SigninTokenConfig selects direct-token existing-account signin for one
// generic OIDC provider whose platform clients present provider ID tokens.
// Source and Complete are borrowed concurrency-safe native owners: Source
// attributes the original token-mode transaction for rate admission and
// Complete verifies the token after one-use state reservation. FlowCookie and
// Device must match original preauth issuance; Cookie, CSRFCookie and Audience
// describe the issued session exactly as the signin callback does. Rate is the
// shared provider owner. MaximumDuration is 1ms..30s. Construction performs no
// IO and snapshots slices.
type SigninTokenConfig struct {
	Network           identityhttp.NetworkConfig
	Provider          oauth.ProviderProfile
	Source            SigninCallbackSource
	Complete          oauth.SigninTokenCompleter
	Rate              *identityhttp.AuthRateLimiter
	Cookie            session.CookiePolicy
	FlowCookie        session.CookiePolicy
	Device            session.BrowserDeviceConfig
	CSRFCookie        session.CSRFCookiePolicy
	Origin            identityhttp.Origin
	CallbackAllowlist []string
	Audience          string
	Now               func() time.Time
	MaximumDuration   time.Duration
	// MFA selects delivery of an OAuth MFA continuation for a user with
	// enrolled factors: 200 mfa_required and, on the exact fresh commit
	// only, its bearer as X-MFA-Token. Complete must be composed with MFA.
	// False refuses such an outcome as unavailable.
	MFA bool
}

// Format redacts borrowed owners and browser-device custody.
func (SigninTokenConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.SigninTokenConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime composition export.
func (SigninTokenConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit runtime composition export.
func (SigninTokenConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type signinTokenState struct {
	facts   identityhttp.NetworkFacts
	request oauth.SigninTokenRequest
	source  oauth.CallbackRateContext
	device  session.BrowserDevice
}

func (signinTokenState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.signinTokenState(redacted)"))
}

// NewSigninTokenHandler selects only POST /v1/oauth/signin-token. It requires
// exact HTTPS tenant and Origin, the original flow and signed device cookies,
// exactly one Idempotency-Key and closed bounded JSON {state, idToken,
// audience}. No header CSRF, query, nonce, user or callback alternatives are
// accepted: the nonce is the original transaction's. The same key and token
// replay a committed signin as 200 {status:"signed_in",replayed:true} without
// cookies; another key or token for a consumed transaction is 409 replayed. Provider/IP admission precedes native
// attribution and per-transaction admission; native completion verifies the
// token after one-use state reservation. Only a fresh exact commit returns 200
// {status:"signed_in"} with separate session and synchronizer cookies; replay,
// denial and unknown outcomes are redacted, no-store and fail closed.
func NewSigninTokenHandler(c SigninTokenConfig) (http.Handler, error) {
	if missing(c.Source) || missing(c.Complete) || !c.Rate.Configured() || c.Now == nil || c.Audience == "" || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	c.CallbackAllowlist = slices.Clone(c.CallbackAllowlist)
	if c.Provider.ValidateQueryCallback() != nil || c.Provider.GoogleAccounts || c.Provider.RedirectURI != string(c.Origin)+"/v1/oauth/callback" || len(c.CallbackAllowlist) == 0 {
		return nil, identityhttp.ErrInvalidInput
	}
	authentication, err := c.Cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	flow, err := c.FlowCookie.DeletionAttributes()
	if err != nil || flow.Name != "__Host-identity_flow" || flow.SameSite != http.SameSiteLaxMode {
		return nil, identityhttp.ErrInvalidInput
	}
	deviceCookie, err := c.Device.Cookie.DeletionAttributes()
	if err != nil || deviceCookie.SameSite != http.SameSiteLaxMode {
		return nil, identityhttp.ErrInvalidInput
	}
	csrf, err := c.CSRFCookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	names := []string{authentication.Name, flow.Name, deviceCookie.Name, csrf.Name}
	for i, name := range names {
		for _, other := range names[i+1:] {
			if strings.EqualFold(name, other) {
				return nil, identityhttp.ErrInvalidInput
			}
		}
	}
	devices, err := session.NewBrowserDeviceCodec(c.Device)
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
	delivery := Config{Provider: c.Provider, Cookie: c.Cookie, Now: c.Now}
	selected := SigninCallbackConfig{CSRFCookie: c.CSRFCookie, Audience: c.Audience}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[signinTokenState]{MaximumDuration: c.MaximumDuration, Reject: signinTokenReject,
		Decode: func(r *http.Request) (s signinTokenState, err error) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/oauth/signin-token" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
				return s, identity.ForbiddenError{}
			}
			if _, err := origins.CheckBound(r, c.Origin); err != nil {
				return s, identity.ForbiddenError{}
			}
			key, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			for name := range r.Header {
				if strings.EqualFold(name, "X-CSRF-Token") {
					return s, identityhttp.ErrInvalidInput
				}
			}
			bearer, _, err := decoder.CookieBearer(r, flow.Name, identityhttp.HeaderRequired)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			if _, err := session.ParseToken(bearer.Token()); err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			device, _, err := decoder.CookieBearer(r, deviceCookie.Name, identityhttp.HeaderRequired)
			if err != nil {
				return s, identityhttp.ErrInvalidInput
			}
			s.device, err = devices.Resolve(r.Context(), c.Now(), s.facts.TenantID(), s.facts.Origin(), device.Token())
			if err != nil {
				return s, identity.ForbiddenError{}
			}
			state, token, audience, err := signinTokenJSON(decoder, r, c.Provider.MaxTokenBytes)
			r.Context().Value(oneTapCallbackKey{}).(*oneTapCallbackDelivery).credential = token
			if err != nil {
				return s, err
			}
			s.request = oauth.SigninTokenRequest{TenantID: s.facts.TenantID(), Provider: oauth.ProviderID(c.Provider.ID), State: state, Credential: oauth.TokenCredential{IDToken: token, Audience: audience}, IdempotencyKey: key, FlowCookie: bearer, Origin: string(c.Origin), Network: s.facts.ClientIP().String(), Device: s.device.DeviceID()}
			return s, s.request.Validate()
		},
		Authenticate: func(r *http.Request, s signinTokenState) (signinTokenState, error) {
			admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, "identity.oauth.signin-token", c.Provider.ID)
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
			attribution := oauth.SigninCallbackRequest{Callback: callback, TenantID: s.request.TenantID, FlowCookie: s.request.FlowCookie, Origin: s.request.Origin, Network: s.request.Network, Device: s.request.Device}
			s.source, err = c.Source.SigninCallbackRateSource(r.Context(), attribution)
			return s, err
		},
		Admit: func(r *http.Request, s signinTokenState) error {
			if s.source.ProviderID != c.Provider.ID {
				return identity.ForbiddenError{}
			}
			admission, err := c.Rate.AdmitProviderTransaction(r.Context(), s.facts, "identity.oauth.signin-token", s.source.ProviderID, s.source.TransactionID, s.source.Lifetime)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return providerRateFailure{retry: admission.RetryAfter}
			}
			if err == nil && !admission.Allowed {
				return identityhttp.ErrRateUnavailable
			}
			return err
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s signinTokenState) {
			owner := r.Context().Value(oneTapCallbackKey{}).(*oneTapCallbackDelivery)
			if owner.committed {
				return
			}
			if !s.device.ExpiresAt().After(c.Now()) {
				signinTokenReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			out, err := c.Complete.SigninToken(r.Context(), s.request)
			if err != nil {
				signinTokenReject(w, r, err)
				return
			}
			if out.MFA != nil {
				if !c.MFA {
					signinTokenReject(w, r, identityhttp.ErrUnavailable)
					return
				}
				oauthMFAChallenge(w, r, c.Now, signinTokenReject, owner, s.device, *out.MFA)
				return
			}
			callback, ok := out.Outcome.RedirectURI()
			if _, err := oauth.NewValidatedCallbackURL(callback.String(), c.CallbackAllowlist); err != nil || !ok || out.Outcome.Denied() {
				signinTokenReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			if out.Session.Replayed {
				// The same key and token replay the committed signin. Its
				// session and synchronizer were delivered once and are never
				// recreated, so the replay carries no cookies.
				if out.Session.CommitOutcome != identity.CommitOutcomeCommitted || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
					signinTokenReject(w, r, identityhttp.ErrUnavailable)
					return
				}
				owner.emit = func() ([]string, error) { return nil, nil }
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("{\"status\":\"signed_in\",\"replayed\":true}\n"))
				return
			}
			// The commit hook owns the final clock/context check and the one
			// transfer of fresh credentials into cookies.
			owner.emit = func() ([]string, error) {
				if r.Context().Err() != nil || !s.device.ExpiresAt().After(c.Now()) {
					return nil, identityhttp.ErrUnavailable
				}
				cookies, current, err := signinCallbackDelivery(delivery, selected, s.request.TenantID, out)
				if err != nil || len(cookies) != 2 || current == nil || !current() || r.Context().Err() != nil {
					return nil, identityhttp.ErrUnavailable
				}
				return cookies, nil
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\"status\":\"signed_in\"}\n"))
		},
	})
	if err != nil {
		return nil, err
	}
	// The One Tap delivery wrapper is the shared fresh-commit cookie gate: it
	// clears the borrowed token bytes and emits cookies only on the 200 commit.
	return &oneTapCallbackHandler{pipeline: pipeline}, nil
}

// signinTokenJSON reads exactly state, idToken and audience as bounded JSON
// strings. Nonce, user and callback members are refused.
func signinTokenJSON(decoder *identityhttp.RequestDecoder, r *http.Request, maxToken int) (string, []byte, string, error) {
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if err != nil || len(fields) != 3 {
		return "", nil, "", identityhttp.ErrInvalidInput
	}
	read := func(name string, limit int) (string, error) {
		var value string
		raw, ok := fields[name]
		if !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil || len(value) == 0 || len(value) > limit {
			return "", identityhttp.ErrInvalidInput
		}
		return value, nil
	}
	state, err := read("state", 43)
	if err != nil || len(state) != 43 {
		return "", nil, "", identityhttp.ErrInvalidInput
	}
	// A compact JWT is unescaped base64url and dots: copy the quoted bytes
	// straight into owned []byte, never through an immutable string.
	raw := fields["idToken"]
	if len(raw) < 3 || len(raw)-2 > maxToken || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", nil, "", identityhttp.ErrInvalidInput
	}
	for _, b := range raw[1 : len(raw)-1] {
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.') {
			return "", nil, "", identityhttp.ErrInvalidInput
		}
	}
	token := bytes.Clone(raw[1 : len(raw)-1])
	audience, err := read("audience", 1024)
	if err != nil {
		return "", nil, "", err
	}
	return state, token, audience, nil
}

func signinTokenReject(w http.ResponseWriter, _ *http.Request, cause error) {
	status, code := http.StatusServiceUnavailable, "unavailable"
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var proofDenied identity.ProofDeniedError
	var conflict identity.ConflictError
	var native *oauth.Error
	var replayed oauth.SigninTokenReplayedError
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
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{code})
}

// signinTokenMFAMethods are the factors an OAuth continuation can be completed
// with under X-MFA-Variant: oauth: TOTP through POST /v1/mfa/totp-verify and a
// recovery code through POST /v1/mfa/recovery-use.
var signinTokenMFAMethods = []string{"totp", "recovery-code"}

// signinTokenMFAResponse is the transport projection of an OAuth signin that
// requires MFA: no session, only the continuation to complete with
// X-MFA-Variant: oauth through POST /v1/mfa/totp-verify or, with a recovery
// code, POST /v1/mfa/recovery-use.
type signinTokenMFAResponse struct {
	Status             string             `json:"status"`
	Replayed           bool               `json:"replayed,omitempty"`
	ChallengeID        identity.CommandID `json:"challengeID"`
	ChallengeMethods   []string           `json:"challengeMethods"`
	ChallengeExpiresAt string             `json:"challengeExpiresAt"`
}

// oauthMFAChallenge answers a committed OAuth MFA challenge for the
// signin-token and popup-complete responses: 200 mfa_required naming the
// continuation. Only the exact fresh commit reveals its bearer, once, as
// X-MFA-Token, which the shared commit gate emits only on that 200; a replay
// names the same continuation without it, and nothing sets a cookie.
func oauthMFAChallenge(w http.ResponseWriter, r *http.Request, now func() time.Time, reject func(http.ResponseWriter, *http.Request, error), owner *oneTapCallbackDelivery, device session.BrowserDevice, challenge oauth.SigninMFAChallenge) {
	// Only factors with an OAuth completion route may be advertised; any
	// other would hand the client a continuation nothing can complete.
	if len(challenge.Methods) == 0 || slices.ContainsFunc(challenge.Methods, func(m string) bool { return !slices.Contains(signinTokenMFAMethods, m) }) {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	at := now()
	if at.IsZero() || !at.Before(challenge.ExpiresAt) || challenge.ExpiresAt.After(at.Add(5*time.Minute+identity.MaximumStampLead)) {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	body := signinTokenMFAResponse{Status: "mfa_required", Replayed: challenge.Replayed, ChallengeID: challenge.ContinuationID, ChallengeMethods: challenge.Methods, ChallengeExpiresAt: challenge.ExpiresAt.UTC().Format(time.RFC3339)}
	var token string
	if !challenge.Replayed {
		if err := challenge.Proof.Transfer(r.Context(), func(_ context.Context, wire []byte) error {
			if len(wire) < 32 || len(wire) > 4096 || strings.ContainsAny(string(wire), "\r\n") {
				return identityhttp.ErrUnavailable
			}
			token = string(wire)
			return nil
		}); err != nil {
			reject(w, r, identityhttp.ErrUnavailable)
			return
		}
	}
	wire, err := json.Marshal(body)
	if err != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	owner.emit = func() ([]string, error) {
		at := now()
		if r.Context().Err() != nil || !device.ExpiresAt().After(at) || !at.Before(challenge.ExpiresAt) {
			return nil, identityhttp.ErrUnavailable
		}
		owner.mfaToken = token
		return nil, nil
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(wire, '\n'))
}
