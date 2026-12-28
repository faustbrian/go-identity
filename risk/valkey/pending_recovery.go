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
// primary Unknown/noncommit fail closed. When the journal holds the attempt
// under another fingerprint, such as after a policy flag change, the receipt
// is read by the journal's recorded binding; a complete commit resolves the
// row, and the call still returns ErrInvalidCounterCommand with no result. A
// recorded binding this configuration can never plan returns
// ErrInvalidVelocityRecovery, and its row stays pending. Exact committed replay is idempotent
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
	verifier := s.verifier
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
	// read returns the receipt reply, or a transport error with no reply.
	// Cleanup can report cancellation after a complete authenticated reply.
	// Conserve that historical reply, never permission to retain or admit it.
	// A known topology/continuity loss must still deny, including when the
	// transport's final context error masks it.
	read := func(readCtx context.Context, p commandPlan) ([]string, error, error) {
		reply, transportErr := s.transport.executeReadOnlyScript(readCtx, pendingRecoveryScript, p.keys[:2], []string{marker, p.fingerprint, strconv.Itoa(len(p.targets))})
		lateContext := errors.Is(transportErr, context.Canceled) || errors.Is(transportErr, context.DeadlineExceeded)
		if transportErr != nil && (!lateContext || errors.Is(transportErr, errNativeContinuity)) {
			return nil, nil, errors.Join(ErrUnavailable, readCtx.Err())
		}
		s.transport.mu.Lock()
		lost := s.transport.continuityLost
		s.transport.mu.Unlock()
		if lost {
			return nil, nil, errors.Join(ErrUnavailable, readCtx.Err())
		}
		return reply, transportErr, nil
	}
	return velocity.RecoverRecordedPending(bounded, journal, s.issuer, command, s.transport.config.timeout, check,
		func(readCtx context.Context, c risk.CounterCommand) (risk.CounterResult, error) {
			reply, transportErr, err := read(readCtx, plan)
			if err != nil {
				return risk.CounterResult{}, err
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
		},
		// The journal holds this attempt under its original fingerprint, so
		// the receipt is addressed by that recorded binding, never by command.
		func(readCtx context.Context, r risk.CounterBinding) ([]risk.Counter, error) {
			// The core already holds r to the command's tenant, operation,
			// phase and attempt, and the lease to that tenant. A binding this
			// configuration cannot plan never resolves: report it as invalid
			// recovery, distinct from the ErrInvalidCounterCommand a resolved
			// row reports.
			if s.layout.admitsRecorded(r) != nil {
				return nil, risk.ErrInvalidVelocityRecovery
			}
			recorded, err := s.layout.plan(r, lb.Epoch, plan.replay)
			if err != nil {
				return nil, risk.ErrInvalidVelocityRecovery
			}
			reply, transportErr, err := read(readCtx, recorded)
			if err != nil {
				return nil, err
			}
			snapshot, ok := decodeRecordedReceipt(r, reply)
			if !ok {
				return nil, errors.Join(ErrUnavailable, readCtx.Err())
			}
			return snapshot, errors.Join(transportErr, readCtx.Err())
		})
}
