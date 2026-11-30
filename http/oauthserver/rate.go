package oauthserverhttp

import (
	"time"

	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// RateConfig borrows one concurrency-safe strong rate store and a prompt,
// trusted concurrent clock. Namespace is immutable deployment rate identity;
// changing it resets budgets. MaximumDuration is 1ms..2s. No process-local
// fallback, background work or store ownership is introduced.
type RateConfig struct {
	Shared          ratelimit.StrictBackend
	Namespace       string
	Now             func() time.Time
	MaximumDuration time.Duration
}
