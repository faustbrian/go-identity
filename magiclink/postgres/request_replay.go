package magiclinkpostgres

import (
	"context"

	"github.com/faustbrian/go-identity/magiclink"
)

// KeyedRequestReplay reports whether r's idempotency key already maps, under
// the exact intent Request would resolve and only for r's own authenticated
// original browser, to a committed request. Requests for absent, unverified
// and registered addresses journal the same operation, so the answer does not
// depend on the address. A transport may then skip its destination budget
// (never its IP budget): Request of the same input only replays that
// immutable receipt and issues no new link or delivery.
//
// It reads only. An absent key, another browser, a changed intent, a record
// that is not committed (refused, in progress or unknown) and every error
// return false; callers must then admit the request normally. It is refused
// on a CAPTCHA-selected owner; use KeyedCaptchaRequestReplay there.
func (s *RequestService) KeyedRequestReplay(ctx context.Context, r magiclink.RequestRequest) (bool, error) {
	if s == nil || s.captcha != nil {
		return false, invalid()
	}
	return s.keyedReplay(ctx, r)
}

// KeyedCaptchaRequestReplay is KeyedRequestReplay for a CAPTCHA-selected
// owner. The token is not part of the keyed intent: a same-key retry with
// another token is the same request, as Request treats it. The probe never
// reads, verifies or charges the token, and a rejected CAPTCHA (released, not
// committed) or a journaled risk refusal (aborted) reads false.
func (s *RequestService) KeyedCaptchaRequestReplay(ctx context.Context, r magiclink.CaptchaRequest) (bool, error) {
	if s == nil || s.captcha == nil || r.Validate() != nil {
		return false, invalid()
	}
	return s.keyedReplay(ctx, r.Request)
}

func (s *RequestService) keyedReplay(ctx context.Context, r magiclink.RequestRequest) (bool, error) {
	if ctx == nil || s.config == nil || r.Validate() != nil {
		return false, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, s.config().MaximumDuration)
	defer cancel()
	k, err := s.requestKey(ctx, r)
	if err != nil {
		return false, err
	}
	coordinator, _, err := s.coordinator(&requestPhase{service: s, request: k.request, canonical: k.canonical, flow: k.flow})
	if err != nil {
		return false, err
	}
	return coordinator.ReadCommittedRequestKey(ctx, k.scope, r.IdempotencyKey, k.intent, k.caller, s.operation())
}
