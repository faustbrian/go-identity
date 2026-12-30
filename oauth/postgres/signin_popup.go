package postgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// popupResultProfile domain-separates sealed popup results from every other
// envelope this service writes.
const popupResultProfile = "golib.identity.oauth.popup-result.v1"

// popupResultWireLimit bounds the sealed envelope so its base64url text stays
// within oauth.MaxEncryptedIdentityResultBytes.
const popupResultWireLimit = oauth.MaxEncryptedIdentityResultBytes / 4 * 3

// signinPopupPresentation is what the opener presents at popup-complete: the
// channel the popup page named and the acknowledgement secret it held.
type signinPopupPresentation struct {
	channel oauth.PopupChannel
	ack     oauth.PopupAcknowledgement
}

// popupChannel derives the stable, nonsecret result channel of one popup
// transaction from the tenant and transaction ID, so start replays name the
// same channel without storing it.
func (s *SigninService) popupChannel(tenant identity.TenantID, transaction string) oauth.PopupChannel {
	mac := hmac.New(sha256.New, s.config.IntentKey[:])
	_, _ = mac.Write([]byte("golib.identity.oauth.popup-channel.v1\x00"))
	for _, value := range []string{string(tenant), transaction} {
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		_, _ = mac.Write([]byte(value))
	}
	return oauth.PopupChannel(base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))
}

// checkPopupMode keeps the modes frozen at start apart: a popup transaction
// completes only through PopupComplete with its channel and the
// acknowledgement hashing to its commitment, and nothing else completes it.
// The check precedes any reservation, so a wrong acknowledgement leaves the
// transaction active.
func (s *SigninService) checkPopupMode(flow signinCallbackFlow, popup *signinPopupPresentation) error {
	commitment := flow.binding.Input.Popup
	if (len(commitment) != 0) != (popup != nil) {
		return identity.ForbiddenError{}
	}
	if popup == nil {
		return nil
	}
	if flow.erased {
		return oauth.PopupReplayedError{}
	}
	want := s.popupChannel(flow.binding.Input.Binding.TenantID, flow.binding.Input.Binding.RecordID)
	presented := popup.ack.Commitment()
	channelOK := subtle.ConstantTimeCompare([]byte(want), []byte(popup.channel))
	ackOK := subtle.ConstantTimeCompare(presented[:], commitment)
	if channelOK&ackOK != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func popupResultAAD(tenant identity.TenantID, channel oauth.PopupChannel, provider string) (envelope.Context, error) {
	return envelope.NewContext(map[string]string{"profile": popupResultProfile, "tenant": string(tenant), "channel": string(channel), "provider": provider})
}

// sealPopupResult encrypts the exact provider callback query to this
// deployment's envelope keys under associated data binding the tenant, the
// channel (itself bound to the transaction) and the provider.
func (s *SigninService) sealPopupResult(ctx context.Context, tenant identity.TenantID, channel oauth.PopupChannel, provider, raw string) (oauth.EncryptedIdentityResult, error) {
	aad, err := popupResultAAD(tenant, channel, provider)
	if err != nil {
		return "", identity.UnavailableError{}
	}
	plain := []byte(raw)
	defer clear(plain)
	wire, err := s.seal(ctx, aad, plain)
	if err != nil {
		return "", contextOr(ctx, identity.UnavailableError{})
	}
	defer clear(wire)
	if len(wire) == 0 || len(wire) > popupResultWireLimit {
		return "", identity.UnavailableError{}
	}
	return oauth.EncryptedIdentityResult(base64.RawURLEncoding.EncodeToString(wire)), nil
}

// openPopupResult reverses sealPopupResult. Any handle that does not open
// under exactly this tenant, channel and provider is refused.
func (s *SigninService) openPopupResult(ctx context.Context, tenant identity.TenantID, channel oauth.PopupChannel, provider string, result oauth.EncryptedIdentityResult) (string, error) {
	wire, err := base64.RawURLEncoding.Strict().DecodeString(string(result))
	if err != nil {
		return "", identity.ForbiddenError{}
	}
	defer clear(wire)
	aad, err := popupResultAAD(tenant, channel, provider)
	if err != nil {
		return "", identity.ForbiddenError{}
	}
	plain, err := s.open(ctx, aad, wire, popupResultWireLimit)
	if err != nil {
		return "", contextOr(ctx, identity.ForbiddenError{})
	}
	defer clear(plain)
	if len(plain) < 1 || len(plain) > 4<<10 {
		return "", identity.ForbiddenError{}
	}
	return string(plain), nil
}

// parsePopupCallback parses a sealed callback query with the provider's
// configured profile, as the shared callback transport does.
func (s *SigninService) parsePopupCallback(ctx context.Context, provider, raw string) (oauth.Callback, error) {
	profile, ok := s.profiles[provider]
	if !ok {
		return oauth.Callback{}, identity.ForbiddenError{}
	}
	details := oauth2ProfileDetails(s.oauth2Profiles, provider)
	if details == nil {
		return oauth.ParseQueryCallback(ctx, raw, profile)
	}
	return oauth.ParseOAuth2QueryCallbackWithPolicy(ctx, raw, profile.RedirectURI, oauth.OAuth2UserInfoProfile{Profile: profile, Details: *details}, s.oauth2TokenPolicies[provider])
}

// PopupCallback answers a provider callback that arrived in the popup window
// of a popup-mode signin. Custody has one source: the exact Raw query is
// reparsed with the configured profile, and that one parse authenticates the
// original transaction and browser exactly as the redirect callback does and
// is what gets sealed. Signin.Callback selects the provider and must carry
// the same state and variant, or the callback is refused; its code is never
// used. Nothing is reserved or exchanged: a
// successful callback is sealed into an oauth.EncryptedIdentityResult for the
// opener, and a provider denial closes the transaction through the ordinary
// denial path and reports only Denied. A transaction that is not in popup mode
// is refused, and a closed one is oauth.PopupReplayedError. The caller retains
// and destroys Signin.Callback.
func (s *SigninCompletionService) PopupCallback(ctx context.Context, r oauth.PopupCallbackRequest) (out oauth.PopupCallbackResult, err error) {
	if ctx == nil || s == nil || s.start == nil || r.Validate() != nil || r.Signin.Callback.Token() {
		return out, identity.InvalidInputError{Field: "oauth_popup_callback"}
	}
	ctx, stop := context.WithTimeout(ctx, s.start.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = oauth.PopupCallbackResult{}, identity.UnavailableError{}
		}
	}()
	callback, err := s.start.parsePopupCallback(ctx, r.Signin.Callback.Profile().ID, r.Raw)
	if err != nil {
		return out, contextOr(ctx, identity.ForbiddenError{})
	}
	defer callback.Destroy()
	signin := r.Signin
	signin.Callback = callback
	if callback.Token() || signin.Validate() != nil || callback.Denied() != r.Signin.Callback.Denied() || !samePopupCallbackState(ctx, callback, r.Signin.Callback) {
		return out, identity.ForbiddenError{}
	}
	flow, err := s.start.loadSigninCallback(ctx, signin)
	if err != nil {
		return out, err
	}
	defer flow.destroyWith(ctx)
	if len(flow.binding.Input.Popup) == 0 {
		return out, identity.ForbiddenError{}
	}
	if flow.erased {
		return out, oauth.PopupReplayedError{}
	}
	b := flow.binding.Input.Binding
	out = oauth.PopupCallbackResult{Channel: s.start.popupChannel(b.TenantID, b.RecordID), TargetOrigin: s.start.config.Origin}
	if callback.Denied() {
		if _, err := s.deniedCallback(ctx, signin, flow); err != nil {
			return oauth.PopupCallbackResult{}, err
		}
		out.Denied = true
		return out, nil
	}
	out.Result, err = s.start.sealPopupResult(ctx, b.TenantID, out.Channel, flow.binding.Provider.ID, r.Raw)
	if err != nil {
		return oauth.PopupCallbackResult{}, err
	}
	return out, nil
}

// samePopupCallbackState requires the transport's parsed callback to carry
// the same state as the Raw query that is authenticated and sealed, so the
// two can never select different transactions.
func samePopupCallbackState(ctx context.Context, sealed, parsed oauth.Callback) bool {
	var state []byte
	defer func() { clear(state) }()
	if useRPCallbackState(ctx, sealed, func(_ context.Context, value []byte) error {
		state = bytes.Clone(value)
		return nil
	}) != nil || len(state) == 0 {
		return false
	}
	return useRPCallbackState(ctx, parsed, func(_ context.Context, value []byte) error {
		if !bytes.Equal(value, state) {
			return identity.ForbiddenError{}
		}
		return nil
	}) == nil
}

// PopupComplete completes a popup-mode signin for the opener. The sealed
// result opens only under the request's tenant, channel and provider; the
// channel must be the original transaction's and the acknowledgement must
// hash to the commitment frozen at start, checked before any reservation.
// The original transaction then completes through the same reservation,
// exchange, account, policy and session path as Callback, so an account the
// redirect callback refuses is refused here too. With MFA composed, an
// enrolled user continues into the OAuth MFA challenge as with signin-token:
// the result carries MFA, whose one-time bearer the caller must deliver. A
// closed transaction is oauth.PopupReplayedError. Only this first commit
// returns bearer and CSRF, or the challenge bearer.
func (s *SigninCompletionService) PopupComplete(ctx context.Context, r oauth.PopupCompleteRequest) (out oauth.SigninCallbackResult, err error) {
	if ctx == nil || s == nil || s.start == nil || r.Validate() != nil || r.Origin != s.start.config.Origin {
		return out, identity.InvalidInputError{Field: "oauth_popup_complete"}
	}
	if _, ok := s.start.profiles[string(r.Provider)]; !ok {
		return out, identity.InvalidInputError{Field: "oauth_popup_complete"}
	}
	raw, err := s.start.openPopupResult(ctx, r.TenantID, r.Channel, string(r.Provider), r.Result)
	if err != nil {
		return out, err
	}
	callback, err := s.start.parsePopupCallback(ctx, string(r.Provider), raw)
	if err != nil {
		return out, contextOr(ctx, identity.ForbiddenError{})
	}
	defer callback.Destroy()
	request := oauth.SigninCallbackRequest{Callback: callback, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network, Device: r.Device}
	if _, ok := callback.Input(); !ok || request.Validate() != nil {
		return out, identity.ForbiddenError{}
	}
	return s.complete(ctx, request, nil, &signinPopupPresentation{channel: r.Channel, ack: r.Acknowledgement})
}

var _ oauth.PopupSignin = (*SigninCompletionService)(nil)
