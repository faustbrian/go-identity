package sessionhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	accountSetRebindOperation = "identity.session.container-rebind"
	accountSetRebindPath      = "/v1/session/container/rebind"
)

// AccountSetRebindConfig selects an exact HTTPS recovery profile. ReadMember
// must use the native primary owner to prove current original cookie, stored
// synchronizer and immutable slot custody under the request context. Historical
// receipts, cached projections and the active selector are not substitutes.
type AccountSetRebindConfig struct {
	Network         identityhttp.NetworkConfig
	Origin          identityhttp.Origin
	Audience        string
	BootstrapKey    session.DigestKey
	SessionCookie   session.CookiePolicy
	Rate            *identityhttp.KeyedSecretRateLimiter
	Now             func() time.Time
	MaximumDuration time.Duration
	ReadMember      func(context.Context, AccountSetRebindInput) (AccountSetRebindResult, error)
}

// AccountSetRebindInput carries fresh original possession for this request
// only. Do not retain, log or serialize it.
type AccountSetRebindInput struct {
	Scope      session.SessionSetScope
	Credential session.SessionSetCredential
	Network    netip.Addr
	Original   session.GetRequest
	SessionID  string
	CSRF       session.CSRFToken
}

func (AccountSetRebindInput) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("sessionhttp.AccountSetRebindInput(redacted)"))
}
func (AccountSetRebindInput) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (AccountSetRebindInput) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AccountSetRebindResult is exact native primary membership and original
// deadline metadata, not a bearer or reusable admission grant.
type AccountSetRebindResult struct {
	Set                session.SessionSet
	Session            session.Session
	Slot               uint8
	ExpiresAt          time.Time
	AdmissionExpiresAt time.Time
}

type accountSetRebindAttempt struct {
	facts identityhttp.NetworkFacts
	input AccountSetRebindInput
	token session.Token
}

// NewAccountSetRebindOperation restores only the originally assigned slot from
// live primary custody. It neither replays enrollment nor changes the active
// member, the set, its sessions or their original lifetimes.
func NewAccountSetRebindOperation(c AccountSetRebindConfig) (identityhttp.OperationDescriptor, error) {
	cookie, err := c.SessionCookie.DeletionAttributes()
	if err != nil || c.ReadMember == nil || c.Now == nil || !c.Rate.Configured() ||
		cookie.Name == accountSetBrowserCookieName || strings.HasPrefix(cookie.Name, "__Host-identity-account-slot-") {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	guard, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: []identityhttp.Origin{c.Origin}, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: guard, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	codec, err := NewAccountSetBrowserCookieCodec(c.BootstrapKey)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	if err := codec.validateScope(session.SessionSetScope{TenantID: "configuration", Origin: string(c.Origin), Audience: c.Audience}); err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	pipeline, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[accountSetRebindAttempt]{
		MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (accountSetRebindAttempt, error) {
			return decodeAccountSetRebind(r, c, cookie.Name, network, decoder, guard, csrf)
		},
		Authenticate: func(_ *http.Request, in accountSetRebindAttempt) (accountSetRebindAttempt, error) { return in, nil },
		Admit: func(r *http.Request, in accountSetRebindAttempt) error {
			admission, err := c.Rate.AdmitInspectionIP(r.Context(), in.facts, accountSetRebindOperation)
			return accountSetRebindRateResult(r.Context(), admission, err)
		},
		Reject: func(w http.ResponseWriter, _ *http.Request, err error) { rejectAccountSetRebind(w, err) },
		Handle: func(w http.ResponseWriter, r *http.Request, in accountSetRebindAttempt) {
			handleAccountSetRebind(w, r, c, codec, in)
		},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: accountSetRebindOperation, Handler: protectAccountSetSlotDelivery(pipeline),
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err == nil {
		op.Wire = accountSetRebindWire(cookie.Name)
	}
	return op, err
}

func decodeAccountSetRebind(r *http.Request, c AccountSetRebindConfig, ordinaryCookie string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, guard *identityhttp.OriginGuard, csrf *identityhttp.CSRFDecoder) (accountSetRebindAttempt, error) {
	var zero accountSetRebindAttempt
	if r.URL.Path != accountSetRebindPath || r.URL.EscapedPath() != accountSetRebindPath {
		return zero, getFailure{status: http.StatusNotFound, code: "not_found"}
	}
	if r.Method != http.MethodPost {
		return zero, getFailure{status: http.StatusMethodNotAllowed, code: "method_not_allowed", allow: http.MethodPost}
	}
	if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	for name := range r.Header {
		if strings.EqualFold(name, accountSetCallerSlotHeader) || strings.EqualFold(name, accountSetCurrentCSRFHeader) {
			return zero, identityhttp.ErrInvalidInput
		}
	}
	facts, err := network.Resolve(r)
	if err != nil || facts.Realm() != identityhttp.RealmTenant || facts.Origin() != string(c.Origin) {
		return zero, getFailure{status: http.StatusMisdirectedRequest, code: "misdirected_request"}
	}
	if _, err := guard.CheckBound(r, c.Origin); err != nil {
		return zero, getFailure{status: http.StatusForbidden, code: "origin_denied"}
	}
	body, err := identityhttp.DecodeJSON[struct {
		SessionID string `json:"sessionID"`
	}](decoder, r)
	if err != nil || !accountSetSessionLocator(body.SessionID) || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	sync, _, err := identityhttp.DecodeCSRF(csrf, r, session.ParseCSRFToken)
	if err != nil {
		return zero, session.ErrCSRFDenied
	}
	wire, found, err := decoder.CookieBearer(r, ordinaryCookie, identityhttp.HeaderOptional)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	if !found {
		return zero, session.ErrSessionSetForbidden
	}
	token, err := session.ParseToken(wire.Token())
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	original, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	in := AccountSetRebindInput{Scope: session.SessionSetScope{TenantID: facts.TenantID(), Origin: facts.Origin(), Audience: c.Audience}, Network: facts.ClientIP(),
		Original: session.GetRequest{TenantID: facts.TenantID(), Credential: original}, SessionID: body.SessionID, CSRF: sync}
	return accountSetRebindAttempt{facts: facts, input: in, token: token}, nil
}

func handleAccountSetRebind(w http.ResponseWriter, r *http.Request, c AccountSetRebindConfig, codec *AccountSetBrowserCookieCodec, attempt accountSetRebindAttempt) {
	in := attempt.input
	browser, present, err := codec.Read(r, in.Scope)
	if err != nil {
		rejectAccountSetRebind(w, identityhttp.ErrInvalidInput)
		return
	}
	if !present {
		rejectAccountSetRebind(w, session.ErrSessionSetForbidden)
		return
	}
	in.Scope.ContainerID, in.Credential = browser.ContainerID, browser.Credential
	ctx := r.Context()
	out, err := c.ReadMember(ctx, in)
	if err != nil {
		rejectAccountSetRebind(w, err)
		return
	}
	set, setErr := out.Set.Bindings()
	original, originalErr := out.Session.Bindings()
	validAt := func(at time.Time) bool {
		return ctx.Err() == nil && accountSetCurrent(at, out.AdmissionExpiresAt) && accountSetCurrent(at, out.ExpiresAt)
	}
	if setErr != nil || originalErr != nil || set.Scope() != in.Scope || set.Version == 0 || original.SessionID != in.SessionID ||
		original.TenantID != in.Scope.TenantID || original.Audience != in.Scope.Audience || !validAt(c.Now()) {
		rejectAccountSetRebind(w, identityhttp.ErrUnavailable)
		return
	}
	member := session.SessionSetMember{SessionID: original.SessionID, UserID: original.UserID, FamilyID: original.FamilyID, Slot: out.Slot}
	var exactMember bool
	for _, candidate := range set.Members {
		if candidate == member && member.Slot != 0 {
			exactMember = true
			break
		}
	}
	if !exactMember {
		rejectAccountSetRebind(w, identityhttp.ErrUnavailable)
		return
	}
	admission, err := c.Rate.AdmitSessionAccountRebindSubject(ctx, attempt.facts, original.UserID)
	if err := accountSetRebindRateResult(ctx, admission, err); err != nil {
		rejectAccountSetRebind(w, err)
		return
	}
	delivery, ok := ctx.Value(accountSetSlotDeliveryKey{}).(*accountSetSlotDelivery)
	at := c.Now()
	if !ok || !validAt(at) {
		rejectAccountSetRebind(w, identityhttp.ErrUnavailable)
		return
	}
	cookie, err := renderAccountSetSlotCookie(out.Slot, attempt.token, out.Session, at)
	if err != nil {
		rejectAccountSetRebind(w, identityhttp.ErrUnavailable)
		return
	}
	delivery.cookie = cookie.String()
	delivery.check.valid = func() bool {
		at := c.Now()
		judged, err := out.Session.DeadlineInstant(at)
		if err == nil {
			_, err = out.Session.Lifetime(judged)
		}
		return err == nil && validAt(at)
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(struct {
		ContainerID string `json:"containerID"`
		SessionID   string `json:"sessionID"`
		SetVersion  uint64 `json:"setVersion"`
		CookieSlot  uint8  `json:"cookieSlot"`
	}{in.Scope.ContainerID, original.SessionID, set.Version, out.Slot})
}

func accountSetRebindRateResult(ctx context.Context, admission identityhttp.AuthRateResult, err error) error {
	if errors.Is(err, identityhttp.ErrRateLimited) {
		return getFailure{status: http.StatusTooManyRequests, code: "rate_limited", retry: admission.RetryAfter}
	}
	if err != nil || !admission.Allowed || ctx.Err() != nil {
		return identityhttp.ErrUnavailable
	}
	return nil
}

func rejectAccountSetRebind(w http.ResponseWriter, err error) {
	status, code := accountSetSelectionStatus(0, err)
	if code == "selection_denied" {
		code = "rebind_denied"
	}
	var failure getFailure
	if errors.As(err, &failure) {
		status, code = failure.status, failure.code
		if failure.allow != "" {
			w.Header().Set("Allow", failure.allow)
		}
		if failure.retry > 0 {
			refreshRetryAfter(w, failure.retry)
		}
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{code})
}
