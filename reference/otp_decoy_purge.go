package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
)

// PurgeExpiredOTPDecoys removes at most limit (1..256) decoy challenges that
// suppressed sends left behind, once they are past expiry and grace. Call it
// periodically from one scheduler: decoys otherwise accumulate. It owns no
// background work, never touches a real challenge and returns how many rows
// it removed; zero means nothing was due.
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
