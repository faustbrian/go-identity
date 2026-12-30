package oauthhttp

import (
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

// popupCompleteOperation is the v1 catalog operation and route identity.
const popupCompleteOperation = "identity.oauth.popup-complete"

// PopupCompleteConfig selects popup-mode signin completion for one provider.
// Popup is the borrowed concurrency-safe native owner that also answers the
// popup callback. FlowCookie and Device must match original preauth issuance;
// Cookie, CSRFCookie and Audience describe the issued session exactly as the
// signin callback does. Rate is the shared provider owner. MaximumDuration is
// 1ms..30s. Construction performs no IO and snapshots slices.
type PopupCompleteConfig struct {
	Network           identityhttp.NetworkConfig
	Provider          oauth.ProviderProfile
	Popup             oauth.PopupSignin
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
	// MFA answers an enrolled user's OAuth MFA challenge as 200 mfa_required
	// with its one-time X-MFA-Token, exactly as signin-token does. Select it
	// only with Popup's MFA composition and the oauth http/mfa completion
	// arms; without it a challenge result is refused as unavailable.
	MFA bool
}

// Format redacts borrowed owners and browser-device custody.
func (PopupCompleteConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.PopupCompleteConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime composition export.
func (PopupCompleteConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText rejects implicit runtime composition export.
func (PopupCompleteConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

type popupCompleteState struct {
	facts   identityhttp.NetworkFacts
	request oauth.PopupCompleteRequest
	device  session.BrowserDevice
}

func (popupCompleteState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthhttp.popupCompleteState(redacted)"))
}

// NewPopupCompleteHandler selects only POST /v1/oauth/popup-complete. It
// requires exact HTTPS tenant and Origin, the original flow and signed device
// cookies and closed bounded JSON {channel, result, acknowledgement}. An
// Idempotency-Key, header CSRF or query is refused: the popup transaction is
// one-use. Provider/IP admission precedes one native call, which checks the
// channel and acknowledgement before reserving the transaction and then
// completes it like the signin callback. Only a fresh exact commit returns
// 200 {status:"signed_in"} with separate session and synchronizer cookies; a
// completed, refused or denied transaction is 409 replayed, a wrong
// acknowledgement 403 denied, and every response is no-store and redacted.
//
// An account the redirect callback refuses is refused the same way: 403
// denied, which closes the transaction, then 409 replayed. With MFA selected,
// an enrolled user's commit answers 200 {status:"mfa_required",
// challengeID, challengeMethods, challengeExpiresAt} with the one-time
// X-MFA-Token header, completed through the oauth http/mfa arms; the closed
// transaction then answers 409 replayed and never repeats the bearer. Admission is the shared
// provider/IP budget only: the transaction is unknown until the sealed result
// opens, so no per-transaction budget applies. The sealed result has no
// lifetime of its own; it is usable exactly as long as its transaction, the
// configured state lifetime.
//
// Openers must draw the acknowledgement from crypto.getRandomValues, accept
// the popup's message only when event.origin is exactly the identity origin
// and event.source is the popup they opened, and check its channel against
// the one signin-start returned.
func NewPopupCompleteHandler(c PopupCompleteConfig) (http.Handler, error) {
	if missing(c.Popup) || !c.Rate.Configured() || c.Now == nil || c.Audience == "" || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return nil, identityhttp.ErrInvalidInput
	}
	c.Provider.Scopes, c.Provider.Algorithms = slices.Clone(c.Provider.Scopes), slices.Clone(c.Provider.Algorithms)
	c.CallbackAllowlist = slices.Clone(c.CallbackAllowlist)
	if c.Provider.ValidateQueryCallback() != nil || c.Provider.RedirectURI != string(c.Origin)+"/v1/oauth/callback" || len(c.CallbackAllowlist) == 0 {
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
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[popupCompleteState]{MaximumDuration: c.MaximumDuration, Reject: popupCompleteReject,
		Decode: func(r *http.Request) (s popupCompleteState, err error) {
			if r.Method != http.MethodPost || r.URL.Path != "/v1/oauth/popup-complete" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
				return s, identityhttp.ErrInvalidInput
			}
			s.facts, err = network.Resolve(r)
			if err != nil || s.facts.Realm() != identityhttp.RealmTenant || s.facts.Scheme() != "https" || s.facts.Origin() != string(c.Origin) {
				return s, identity.ForbiddenError{}
			}
			if _, err := origins.CheckBound(r, c.Origin); err != nil {
				return s, identity.ForbiddenError{}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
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
			channel, result, ack, err := popupCompleteJSON(decoder, r)
			if err != nil {
				return s, err
			}
			s.request = oauth.PopupCompleteRequest{TenantID: s.facts.TenantID(), Provider: oauth.ProviderID(c.Provider.ID), Channel: channel, Result: result, Acknowledgement: ack, FlowCookie: bearer, Origin: string(c.Origin), Network: s.facts.ClientIP().String(), Device: s.device.DeviceID()}
			return s, s.request.Validate()
		},
		Authenticate: func(r *http.Request, s popupCompleteState) (popupCompleteState, error) {
			admission, err := c.Rate.AdmitProviderIP(r.Context(), s.facts, popupCompleteOperation, c.Provider.ID)
			if errors.Is(err, identityhttp.ErrRateLimited) {
				return s, providerRateFailure{retry: admission.RetryAfter}
			}
			if err != nil {
				return s, err
			}
			if !admission.Allowed {
				return s, identityhttp.ErrRateUnavailable
			}
			return s, nil
		},
		Admit: func(_ *http.Request, s popupCompleteState) error {
			if !s.device.ExpiresAt().After(c.Now()) {
				return identityhttp.ErrUnavailable
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, s popupCompleteState) {
			defer s.request.Acknowledgement.Destroy()
			owner := r.Context().Value(oneTapCallbackKey{}).(*oneTapCallbackDelivery)
			if owner.committed {
				return
			}
			if !s.device.ExpiresAt().After(c.Now()) {
				popupCompleteReject(w, r, identityhttp.ErrUnavailable)
				return
			}
			out, err := c.Popup.PopupComplete(r.Context(), s.request)
			if err != nil {
				popupCompleteReject(w, r, err)
				return
			}
			if out.MFA != nil {
				if !c.MFA {
					popupCompleteReject(w, r, identityhttp.ErrUnavailable)
					return
				}
				if out.MFA.Replayed {
					// The one-use transaction already delivered its challenge;
					// a replay never repeats the bearer or the challenge.
					popupCompleteReject(w, r, oauth.PopupReplayedError{})
					return
				}
				oauthMFAChallenge(w, r, c.Now, popupCompleteReject, owner, s.device, *out.MFA)
				return
			}
			if out.Session.Replayed {
				// A historical result never redelivers credentials.
				popupCompleteReject(w, r, oauth.PopupReplayedError{})
				return
			}
			callback, ok := out.Outcome.RedirectURI()
			if _, err := oauth.NewValidatedCallbackURL(callback.String(), c.CallbackAllowlist); err != nil || !ok || out.Outcome.Denied() {
				popupCompleteReject(w, r, identityhttp.ErrUnavailable)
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
	// emits cookies only on the 200 commit.
	return &oneTapCallbackHandler{pipeline: pipeline}, nil
}

// popupCompleteJSON reads exactly channel, result and acknowledgement as
// bounded JSON strings.
func popupCompleteJSON(decoder *identityhttp.RequestDecoder, r *http.Request) (oauth.PopupChannel, oauth.EncryptedIdentityResult, oauth.PopupAcknowledgement, error) {
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	invalid := func() (oauth.PopupChannel, oauth.EncryptedIdentityResult, oauth.PopupAcknowledgement, error) {
		return "", "", oauth.PopupAcknowledgement{}, identityhttp.ErrInvalidInput
	}
	if err != nil || len(fields) != 3 {
		return invalid()
	}
	read := func(name string, limit int) (string, bool) {
		var value string
		raw, ok := fields[name]
		if !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil || len(value) == 0 || len(value) > limit {
			return "", false
		}
		return value, true
	}
	channel, ok := read("channel", 43)
	if !ok || !oauth.PopupChannel(channel).Valid() {
		return invalid()
	}
	result, ok := read("result", oauth.MaxEncryptedIdentityResultBytes)
	if !ok || !oauth.EncryptedIdentityResult(result).Valid() {
		return invalid()
	}
	secret, ok := read("acknowledgement", 43)
	if !ok {
		return invalid()
	}
	ack, err := oauth.ParsePopupAcknowledgement(secret)
	if err != nil {
		return invalid()
	}
	return oauth.PopupChannel(channel), oauth.EncryptedIdentityResult(result), ack, nil
}

func popupCompleteReject(w http.ResponseWriter, _ *http.Request, cause error) {
	status, code := http.StatusServiceUnavailable, "unavailable"
	var invalid identity.InvalidInputError
	var forbidden identity.ForbiddenError
	var proofDenied identity.ProofDeniedError
	var conflict identity.ConflictError
	var native *oauth.Error
	var replayed oauth.PopupReplayedError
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
