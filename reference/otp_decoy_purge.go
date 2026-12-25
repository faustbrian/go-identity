package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
)

// PurgeExpiredOTPDecoys deletes the decoy challenges that suppressed sends
// left behind, once past expiry and grace. Each call reads at most limit
// (1..256) challenges per branch past a watermark that walks every retiring
// challenge, real or decoy, so schedule it from one place often enough to
// keep up with all challenges, not only decoys. It owns no background work,
// never touches a real challenge and returns how many decoys this call
// removed; zero means only that this page held none due.
func (w WorkerSet) PurgeExpiredOTPDecoys(ctx context.Context, limit int) (int, error) {
	s := w.state
	if s == nil {
		return 0, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return 0, err
	}
	defer done()
	c := s.features.migrations
	if c.standalonePasskey || c.otpSchema == "" {
		return 0, identity.UnavailableError{}
	}
	return otppg.PurgeExpiredOTPDecoys(bounded, s.pool, c.otpSchema, limit)
}
