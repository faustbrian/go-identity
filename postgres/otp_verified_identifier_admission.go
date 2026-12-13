package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// Custody belongs only to the original protected Work. The retained root lock
// proves pre-mutation authority; it is not a cache of newly observed authority
// or permission for the feature owner to make a credential mutation.
type otpVerifiedIdentifierAdmission struct {
	owner      OTPReservationContributor
	plan       *admittedKernelPlan
	binding    identity.CommandBinding
	command    identity.Command
	generation uint64
	expected   VerifiedIdentifierAdmission
}

// RequireVerifiedIdentifier checks the command-bound user's original exact
// still-verified email or phone identifier and all three security epochs during
// the native counted-attempt callback. Only the exact live OTP owner may call.
// User then identifier share locks last until transaction end; every live
// failure poisons that Work even if ignored. It creates no credential, proof,
// policy decision or renewable validity. Original intent must supply versions.
func (h OTPAttemptWork) RequireVerifiedIdentifier(ctx context.Context, p OTPAttemptContributor, expected VerifiedIdentifierAdmission) error {
	w, b, err := h.authorityScope(ctx, p)
	if err != nil {
		return err
	}
	return w.requireVerifiedIdentifier(ctx, b, expected)
}

// RequireVerifiedIdentifier fences the original exact verified identifier and
// user security epochs during exact-owner reserve/rebind. Locks and failure
// poisoning match OTPAttemptWork; takeover cannot adopt newly observed intent.
// A stale or returned handle cannot affect a later invocation sharing its Work.
func (h OTPReservationWork) RequireVerifiedIdentifier(ctx context.Context, p OTPReservationContributor, expected VerifiedIdentifierAdmission) error {
	w, b, err := h.authorityScope(ctx, p)
	if err != nil {
		return err
	}
	return w.requireVerifiedIdentifier(ctx, b, expected)
}

// RequireVerifiedIdentifier checks the original exact verified identifier and
// all user security epochs before the protected mutation. The exact native
// owner, command and expected tuple are retained only in that original Work.
// At the coordinator's terminal OTP check, completed feature custody and the
// retained user lock preserve that pre-mutation admission; the original active
// identifier, verification and user/identifier epochs are still rechecked.
// A feature may advance credential authority, but this method neither adopts
// its current epoch nor authorizes that change: the native mutation owner must
// enforce its own credential transition and terminal checks. Missing preflight,
// different original custody and every live denial poison Work. No OTP, session,
// credential, policy authority or renewable validity is created.
func (h OTPApplyWork) RequireVerifiedIdentifier(ctx context.Context, p OTPReservationContributor, expected VerifiedIdentifierAdmission) error {
	w, b, err := h.authorityScope(ctx, p)
	if err != nil {
		return err
	}
	spec, err := h.CommandSpec(p)
	if err != nil || spec.Binding != b || w.state.feature == nil || w.state.feature.Operation != spec.Operation ||
		!w.state.featureAttempted || w.state.featureApplying || w.state.featureCommitting || w.state.featureInvocation != nil {
		return w.fail(ctx, invalidWork())
	}
	r := &h.state.reservation
	original := w.state.otpVerifiedIdentifier
	if original != nil && (original.owner != p || original.plan != r.plan || original.binding != b ||
		original.command != r.command || original.generation != w.state.generation || original.expected != expected) {
		return w.fail(ctx, invalidWork())
	}
	if w.state.featureReceipt == nil {
		// ApplyFeature dispatches its first OTP check before retaining
		// otpCommand and before entering the native feature invocation.
		if w.state.otpCommand != nil {
			return w.fail(ctx, invalidWork())
		}
		if err := w.requireVerifiedIdentifier(ctx, b, expected); err != nil {
			return err
		}
		if original == nil {
			w.state.otpVerifiedIdentifier = &otpVerifiedIdentifierAdmission{owner: p, plan: r.plan,
				binding: b, command: r.command, generation: w.state.generation, expected: expected}
		}
		return nil
	}
	// stageDomainCommit dispatches the second OTP check after the validated
	// native feature receipt and required audit/outbox effects are staged,
	// without closing Work or releasing either original admission lock.
	if original == nil || w.state.otpCommand == nil || *w.state.otpCommand != original.command ||
		w.state.featureReceipt.Operation != spec.Operation || w.state.featureInvocation != nil {
		return w.fail(ctx, invalidWork())
	}
	_, err = w.requireVerifiedIdentifierRow(ctx, b, expected)
	return err
}
