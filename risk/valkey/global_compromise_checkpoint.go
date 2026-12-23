package valkey

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

// GlobalCompromiseCheckpoint is the ephemeral store's subordinate observation
// for one global-compromise cascade: the exact tenant's current published boot
// epoch was proved healthy by a read-only marker check. Only
// CheckpointGlobalCompromise constructs it. Its Observation is sealed by this
// store's native owner, so the identity/risk owner verifies it with the paired
// native verifier rather than trusting copied fields. It is momentary evidence
// to persist and reconcile into one acknowledgement, not an acknowledgement,
// health grant or counter authority. Valkey state is not bound to the global
// authority, so nothing is invalidated. Zero is invalid; formatting and
// serialization are redacted.
type GlobalCompromiseCheckpoint struct{ state *globalCompromiseCheckpoint }
type globalCompromiseCheckpoint struct {
	observation risk.VelocityGlobalObservation
	binding     risk.VelocityGlobalObservationBinding
}

// Valid reports construction by a successful checkpoint.
func (c GlobalCompromiseCheckpoint) Valid() bool { return c.state != nil }

// Observation returns the sealed observation to hand to the identity/risk
// reconciler; zero means invalid.
func (c GlobalCompromiseCheckpoint) Observation() risk.VelocityGlobalObservation {
	if c.state == nil {
		return risk.VelocityGlobalObservation{}
	}
	return c.state.observation
}

// Cascade returns the cascade the observation was taken for.
func (c GlobalCompromiseCheckpoint) Cascade() identity.CascadeID {
	if c.state == nil {
		return ""
	}
	return c.state.binding.Cascade
}

// Tenant returns the observed velocity tenant.
func (c GlobalCompromiseCheckpoint) Tenant() string {
	if c.state == nil {
		return ""
	}
	return c.state.binding.Tenant
}

// Epoch returns the boot epoch observed healthy; zero means invalid.
func (c GlobalCompromiseCheckpoint) Epoch() [16]byte {
	if c.state == nil {
		return [16]byte{}
	}
	return c.state.binding.Epoch
}

// ObservedAt returns the primary UTC time of the authenticated current check
// made before the native marker read: a lower bound on when the store was
// observed healthy, never a time after the read. Zero means invalid.
func (c GlobalCompromiseCheckpoint) ObservedAt() time.Time {
	if c.state == nil {
		return time.Time{}
	}
	return c.state.binding.ObservedAt
}

func (GlobalCompromiseCheckpoint) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "valkey.GlobalCompromiseCheckpoint(redacted)")
}
func (GlobalCompromiseCheckpoint) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (GlobalCompromiseCheckpoint) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// CheckpointGlobalCompromise observes the journal's tenant for the given
// global-compromise cascade. It performs exactly the read-only current check:
// the primary chain must be current and the exact native marker must match.
// It fails closed: a missing, expired, foreign, unpublished or unreachable
// marker, a closed owner or any primary unavailability returns an error and no
// checkpoint, so the identity/risk acknowledgement stays pending. It creates,
// renews or deletes no Valkey state.
func (r VelocityRecovery) CheckpointGlobalCompromise(ctx context.Context, journal velocity.Journal, cascade identity.CascadeID) (GlobalCompromiseCheckpoint, error) {
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return GlobalCompromiseCheckpoint{}, risk.ErrInvalidVelocityRecovery
	}
	if r.state == nil || r.state.transport == nil || ctx == nil {
		return GlobalCompromiseCheckpoint{}, risk.ErrInvalidVelocityRecovery
	}
	s := r.state
	bounded, cancel := context.WithTimeout(ctx, s.transport.config.timeout)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return GlobalCompromiseCheckpoint{}, err
	}
	s.transport.mu.Lock()
	closed := s.transport.closed
	s.transport.mu.Unlock()
	if closed {
		return GlobalCompromiseCheckpoint{}, risk.ErrInvalidVelocityRecovery
	}
	_, observation, err := s.currentBindingAt(bounded, journal, cascade)
	if err != nil {
		return GlobalCompromiseCheckpoint{}, err
	}
	verifier, err := s.issuer.Verifier()
	if err != nil {
		return GlobalCompromiseCheckpoint{}, err
	}
	binding, err := verifier.GlobalObservation(observation)
	if err != nil || binding.Epoch == ([16]byte{}) || binding.Tenant == "" || binding.ObservedAt.IsZero() {
		return GlobalCompromiseCheckpoint{}, ErrUnavailable
	}
	return GlobalCompromiseCheckpoint{state: &globalCompromiseCheckpoint{observation: observation, binding: binding}}, nil
}
