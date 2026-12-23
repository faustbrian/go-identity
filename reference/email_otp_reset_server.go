package reference

import (
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

// The reset owner exposes the native replay probe, so the send route skips
// only its destination bucket for committed replays.
var _ otphttp.KeyedSendReplayer = (*EmailOTPResetService)(nil)

func (s *Server) emailOTPResetFeature(network identityhttp.NetworkConfig, f FeatureSet) (*identityhttp.Feature, error) {
	h := s.state.features.httpEmailOTPReset
	if h == nil {
		return nil, nil
	}
	owner, err := f.EmailOTPReset()
	if err != nil {
		return nil, err
	}
	n := s.state.features.emailOTPReset
	config := otphttp.PasswordResetConfig{
		Network: network, Service: owner, Source: owner,
		DeliveryRate: s.state.httpRate.limiter, CompletionRate: h.rate,
		Origin: identityhttp.Origin(n.config.PreAuth.Origin), Cookie: n.config.PreAuth.Cookie,
		Device: *h.original.device, Address: h.config.Address,
		ActorID: h.config.ActorID, PolicyRevision: h.config.PolicyRevision,
		Now: time.Now, MaximumDuration: s.state.features.timeout,
	}
	feature, err := otphttp.NewPasswordResetFeature(config)
	if err != nil {
		return nil, err
	}
	return &feature, nil
}
