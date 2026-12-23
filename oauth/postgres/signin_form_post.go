package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
)

// formPostSignin resolves the device bound at signin-start for a form_post
// callback, whose cross-site POST carries no device cookie, and returns the
// complete signin request. It authenticates the original transaction and
// browser exactly as the query callback does and reserves nothing.
func (s *SigninService) formPostSignin(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.SigninCallbackRequest, error) {
	if ctx == nil || s == nil || r.Validate() != nil {
		return oauth.SigninCallbackRequest{}, identity.InvalidInputError{Field: "oauth_form_post_callback"}
	}
	request := oauth.SigninCallbackRequest{Callback: r.Callback, TenantID: r.TenantID, FlowCookie: r.FlowCookie, Origin: r.Origin, Network: r.Network}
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
	return s.SigninCallbackRateSource(ctx, request)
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
// browser are authenticated from the frontchannel flow cookie, with the
// device bound at signin-start. After one-use state reservation and before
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
