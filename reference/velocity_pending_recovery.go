package reference

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// RecoverPendingVelocityCounter explicitly resolves an original pending intent
// only from this StoreSet's existing activated native/journal connection. Retain
// the original configured command after a known native commit and primary result
// retention failure. No caller result, replacement epoch or callback is accepted.
// The native owner authenticates current primary/marker/continuity and a complete
// original terminal receipt, then retains on that same original primary row.
// Missing, pending, foreign, expired, immutable Unknown and invalidated custody
// fail closed. Nothing resends a mutation, creates an intent, restores health or
// renews original snapshot times/TTLs. Success is historical retention, not new
// freshness, credential or admission authority. Preserve a known result returned
// alongside an error; that error denies use and never triggers automatic retry.
//
// This trusted deployment API has no HTTP surface. Durable-only/unactivated and
// unsupported configurations deny. Same-tenant recovery is exclusive under the
// existing StoreSet busy owner; calls across tenants may run concurrently. One
// RecoveryTimeout bounds the crossing, joined to Close's existing lifetime. No
// graph lock spans native or primary IO. Neither pool nor Close ownership changes.
func (s StoreSet) RecoverPendingVelocityCounter(ctx context.Context, command risk.CounterCommand) (risk.CounterResult, error) {
	if ctx == nil || s.state == nil {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	if err := ctx.Err(); err != nil {
		return risk.CounterResult{}, err
	}
	state := s.state
	if err := command.ValidateConfiguration(state.policy, state.keys); err != nil {
		return risk.CounterResult{}, err
	}
	tenant := command.Bindings().Tenant
	state.mu.Lock()
	t := state.tenants[tenant]
	if state.closed || state.durable || t == nil || t.busy || t.counter == nil || t.health == nil || t.health.recoverPending == nil {
		state.mu.Unlock()
		return risk.CounterResult{}, identity.UnavailableError{}
	}
	original := t.health
	if state.active == 0 {
		state.drained = make(chan struct{})
	}
	state.active++
	t.busy = true
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		t.busy = false
		state.active--
		if state.active == 0 {
			close(state.drained)
		}
		state.mu.Unlock()
	}()
	bounded, cancel := context.WithTimeout(ctx, state.config.RecoveryTimeout)
	stop := context.AfterFunc(state.lifetime, cancel)
	defer stop()
	defer cancel()
	if err := bounded.Err(); err != nil {
		return risk.CounterResult{}, err
	}
	result, err := original.recoverPending(bounded, command)
	state.mu.Lock()
	current := !state.closed && t.health == original && t.counter != nil
	state.mu.Unlock()
	if !current {
		err = errors.Join(err, identity.UnavailableError{})
	}
	return result, errors.Join(err, bounded.Err())
}
