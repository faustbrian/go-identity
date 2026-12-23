package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// formPostCorrelationDomain separates the form_post correlation from every
// other IntentKey derivation.
const formPostCorrelationDomain = "golib.identity.oauth.form-post-correlation.v1\x00"

// formPostCorrelation derives the secret that binds a form_post callback to
// the browser of one transaction, from the tenant and transaction ID. Start
// replays return the same value without storing it, it authenticates no other
// transaction, and one use follows from the transaction's state reservation.
// Rotating IntentKey changes every correlation: form_post transactions in
// flight at the rotation, at most five minutes of them, are refused with 403
// and their browsers must start again.
func (s *SigninService) formPostCorrelation(tenant identity.TenantID, transaction string) auth.BearerCredential {
	mac := hmac.New(sha256.New, s.config.IntentKey[:])
	_, _ = mac.Write([]byte(formPostCorrelationDomain))
	for _, value := range []string{string(tenant), transaction} {
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		_, _ = mac.Write([]byte(value))
	}
	sum := mac.Sum(nil)
	defer clear(sum)
	return auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(sum))
}

// checkSigninCallbackBrowser proves the original browser at a callback. The
// response mode frozen at signin-start selects the proof: a form_post
// transaction accepts only its correlation, never the flow bearer, so a flow
// bearer in the frontchannel cookie is refused; every other transaction
// accepts only the original flow bearer. Both require the live original
// preauth intent.
func (s *SigninService) checkSigninCallbackBrowser(r signinBrowserScope, v signinRPBinding, flow session.PreAuthTransaction, now time.Time) error {
	b := v.Input.Binding
	if v.Provider.ResponseMode != "form_post" {
		return checkSigninOriginalBrowser(r, flow, s.config.FlowKeys, b.PolicyID, b.PolicyVersion, now)
	}
	original, err := checkSigninBrowserIntent(r, flow, b.PolicyID, b.PolicyVersion)
	if err != nil {
		return err
	}
	if !rpUTCTime(now) || now.Before(original.IssuedAt) || !now.Before(original.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	want := []byte(s.formPostCorrelation(b.TenantID, b.RecordID).Token())
	got := []byte(r.Cookie.Token())
	defer clear(want)
	defer clear(got)
	if subtle.ConstantTimeCompare(want, got) != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

// formPostSignin resolves the device bound at signin-start for a form_post
// callback, whose cross-site POST carries no device cookie, and returns the
// complete signin request, whose browser custody is the correlation. It
// authenticates the original transaction and browser and reserves nothing.
func (s *SigninService) formPostSignin(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.SigninCallbackRequest, error) {
	if ctx == nil || s == nil || r.Validate() != nil {
		return oauth.SigninCallbackRequest{}, identity.InvalidInputError{Field: "oauth_form_post_callback"}
	}
	request := oauth.SigninCallbackRequest{Callback: r.Callback, TenantID: r.TenantID, FlowCookie: r.Correlation, Origin: r.Origin, Network: r.Network}
	flow, err := s.loadSigninCallbackDevice(ctx, request, true)
	if err != nil {
		return oauth.SigninCallbackRequest{}, err
	}
	defer flow.destroyWith(ctx)
	request.Device = flow.binding.Input.Device
	return request, nil
}

// FormPostCallbackRateSource authenticates a form_post callback's original
// state and browser for the transport's provider budget, as
// SigninCallbackRateSource does for the query callback. It reserves, exchanges
// and issues nothing. The caller retains and destroys Callback.
func (s *SigninService) FormPostCallbackRateSource(ctx context.Context, r oauth.FormPostCallbackRequest) (out oauth.CallbackRateContext, err error) {
	if ctx == nil || s == nil {
		return out, identity.InvalidInputError{Field: "oauth_form_post_callback"}
	}
	ctx, stop := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out, err = oauth.CallbackRateContext{}, identity.UnavailableError{}
		}
	}()
	request, err := s.formPostSignin(ctx, r)
	if err != nil {
		return out, err
	}
	return s.rateSource(ctx, request)
}

// FormPostCallbackRateSource implements oauth.FormPostSignin over the start
// owner.
func (s *SigninCompletionService) FormPostCallbackRateSource(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	if s == nil || s.start == nil {
		return oauth.CallbackRateContext{}, identity.InvalidInputError{Field: "oauth_form_post_callback"}
	}
	return s.start.FormPostCallbackRateSource(ctx, r)
}

// FormPostCallback completes a form_post signin. The original transaction and
// browser are authenticated by the transaction's correlation from the
// frontchannel cookie, with the device bound at signin-start; a flow bearer
// there is refused. After one-use state reservation and before
// the code is exchanged, the front-channel ID token is proved against the
// transaction nonce, the client and the code's c_hash; an unproven token, or
// an exchanged identity with another subject, is a definite refusal that
// closes the transaction. Account, collision, MFA, policy and session match
// the query callback. A provider denial closes the transaction without an
// identity. The caller retains and destroys Callback.
func (s *SigninCompletionService) FormPostCallback(ctx context.Context, r oauth.FormPostCallbackRequest) (out oauth.SigninCallbackResult, err error) {
	if ctx == nil || s == nil || s.start == nil {
		return out, identity.InvalidInputError{Field: "oauth_form_post_callback"}
	}
	bounded, stop := context.WithTimeout(ctx, s.start.config.MaximumDuration)
	request, err := s.start.formPostSignin(bounded, r)
	stop()
	if err != nil {
		return out, err
	}
	return s.complete(ctx, request, nil, nil)
}

var _ oauth.FormPostSignin = (*SigninCompletionService)(nil)
