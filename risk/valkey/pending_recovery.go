package valkey

import (
	"context"
	_ "embed"
	"errors"
	"strconv"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

//go:embed pending_recovery.lua
var pendingRecoveryScriptBody string

var pendingRecoveryScript = publicationProfileScript + currentMarkerScript + pendingRecoveryScriptBody

// RecoverPendingCounter recovers this owner's complete original native commit
// after durable result retention failed. Pass the original command and opaque
// activated primary journal. No result, replacement epoch or callback is accepted.
// Missing/pending/foreign native history, lost current authority and immutable
// primary Unknown/noncommit fail closed. Exact committed replay is idempotent
// while the original receipt survives; absent history never means noncommit.
// It neither resends nor restores a mutation, creates an intent, renews original
// times/TTLs, or grants credential/admission authority. The core still checks
// original freshness. A known result survives later errors; errors deny use.
// One configured Timeout bounds all stages. No SQL lock spans native IO. Calls
// are concurrent-safe; pool/native shutdown ownership remains unchanged.
func (r VelocityRecovery) RecoverPendingCounter(ctx context.Context, journal velocity.Journal, command risk.CounterCommand) (risk.CounterResult, error) {
	if ctx == nil || r.state == nil || r.state.transport == nil {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	s := r.state
	if command.ValidateConfiguration(s.layout.policy, s.layout.keys) != nil {
		return risk.CounterResult{}, risk.ErrInvalidCounterCommand
	}
	bounded, cancel := context.WithTimeout(ctx, s.transport.config.timeout)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return risk.CounterResult{}, err
	}
	chain, err := velocity.Current(bounded, journal, s.issuer)
	if err != nil {
		return risk.CounterResult{}, err
	}
	lb, err := s.reader.Lease(chain.Lease)
	if err != nil || lb.Tenant != command.Bindings().Tenant || lb.Namespace != s.layout.replay.Namespace() {
		return risk.CounterResult{}, risk.ErrInvalidVelocityRecovery
	}
	plan, err := s.layout.prepare(command, lb.Epoch)
	if err != nil {
		return risk.CounterResult{}, err
	}
	verifier, err := s.issuer.Verifier()
	if err != nil {
		return risk.CounterResult{}, err
	}
	closure, err := verifier.Eligibility(bounded, chain.Lease, chain.Closure, chain.Publication, chain.Confirmation, chain.Native, chain.Eligibility)
	if err != nil {
		return risk.CounterResult{}, err
	}
	original, err := ownedRecoveryMarker(lb)
	if err != nil {
		return risk.CounterResult{}, err
	}
	marker := coveredPublicationMarker(original, closure, "confirmed")
	check := func(checkCtx context.Context, c risk.CounterCommand) error {
		return s.checkCurrent(checkCtx, c, chain.Lease, chain.Closure, chain.Publication, chain.Confirmation, chain.Native, chain.Eligibility)
	}
	return velocity.RecoverPending(bounded, journal, s.issuer, command, s.transport.config.timeout, check,
		func(readCtx context.Context, c risk.CounterCommand) (risk.CounterResult, error) {
			reply, transportErr := s.transport.executeReadOnlyScript(readCtx, pendingRecoveryScript, plan.keys[:2], []string{marker, plan.fingerprint, strconv.Itoa(len(plan.targets))})
			lateContext := errors.Is(transportErr, context.Canceled) || errors.Is(transportErr, context.DeadlineExceeded)
			if transportErr != nil && (!lateContext || errors.Is(transportErr, errNativeContinuity)) {
				return risk.CounterResult{}, errors.Join(ErrUnavailable, readCtx.Err())
			}
			// Cleanup can report cancellation after a complete authenticated
			// reply. Conserve that historical result, never permission to retain
			// or admit it. A known topology/continuity loss must still deny,
			// including when the transport's final context error masks it.
			s.transport.mu.Lock()
			lost := s.transport.continuityLost
			s.transport.mu.Unlock()
			if lost {
				return risk.CounterResult{}, errors.Join(ErrUnavailable, readCtx.Err())
			}
			result, err := decodeMutationReply(c, reply)
			if err != nil {
				return risk.CounterResult{}, errors.Join(ErrUnavailable, readCtx.Err())
			}
			outcome, _, err := result.Declaration(c)
			if err != nil || outcome != risk.CounterCommitted {
				return risk.CounterResult{}, ErrUnavailable
			}
			return result, errors.Join(transportErr, readCtx.Err())
		})
}
