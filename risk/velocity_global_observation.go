package risk

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// VelocityGlobalObservation is the native owner's sealed observation of one
// exact activated chain for one global-authority cascade: the chain's tenant,
// namespace and epoch, and the primary UTC time of the authenticated
// eligibility check made before the native read, a lower bound on that read.
// Only VelocityNativeIssuer.ReleaseGlobal constructs it, and only the paired
// VelocityNativeVerifier reads it, so a value assembled by any other code
// cannot be presented as an observation. It is evidence for the identity/risk
// owner to persist and reconcile, not an acknowledgement, health grant or
// counter authority. Zero is invalid; formatting and serialization are
// redacted.
type VelocityGlobalObservation struct{ state *velocityGlobalObservation }
type velocityGlobalObservation struct {
	issuer  *velocityNativeAuthority
	binding VelocityGlobalObservationBinding
}

// VelocityGlobalObservationBinding is what a sealed observation attests.
type VelocityGlobalObservationBinding struct {
	Cascade    identity.CascadeID
	Tenant     string
	Namespace  [32]byte
	Epoch      [16]byte
	ObservedAt time.Time
}

// VelocityGlobalObservationHandle is an opened, unreleased global-cascade
// observation: the pre-read bracket has run, the native read has not been
// proved. Only ReleaseGlobal turns it into a VelocityGlobalObservation. Zero
// is invalid; formatting and serialization are redacted.
type VelocityGlobalObservationHandle struct {
	state *velocityGlobalObservationHandle
}
type velocityGlobalObservationHandle struct {
	issuer  *velocityNativeAuthority
	binding VelocityGlobalObservationBinding
	closure VelocityClosureBinding
	l       VelocityLease
	c       VelocityClosure
	p       VelocityPublication
	k       VelocityConfirmation
	a       VelocityNativeConfirmation
	h       VelocityEligibility
}

// ObserveGlobal opens a global-cascade observation of the exact configured
// activated chain: it authenticates the chain and runs its primary-timed
// eligibility check, whose primary time dates the observation. The returned
// closure binding is the one the native marker read must match. The native
// owner then performs that read and calls ReleaseGlobal, which proves the
// same closure still current before sealing; on a failed read it drops the
// handle. An untimed eligibility, a foreign chain or an unavailable primary
// opens nothing.
func (i VelocityNativeIssuer) ObserveGlobal(ctx context.Context, cascade identity.CascadeID, l VelocityLease, c VelocityClosure, p VelocityPublication, k VelocityConfirmation, a VelocityNativeConfirmation, h VelocityEligibility) (VelocityGlobalObservationHandle, VelocityClosureBinding, error) {
	if i.native == nil {
		return VelocityGlobalObservationHandle{}, VelocityClosureBinding{}, ErrInvalidVelocityRecovery
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return VelocityGlobalObservationHandle{}, VelocityClosureBinding{}, ErrInvalidVelocityRecovery
	}
	b, observed, err := (VelocityNativeVerifier{nativeVerifier: i.native}).EligibilityObserved(ctx, l, c, p, k, a, h)
	if err != nil {
		return VelocityGlobalObservationHandle{}, VelocityClosureBinding{}, err
	}
	lb := l.state.binding
	return VelocityGlobalObservationHandle{state: &velocityGlobalObservationHandle{issuer: i.native,
		binding: VelocityGlobalObservationBinding{Cascade: cascade, Tenant: lb.Tenant, Namespace: lb.Namespace, Epoch: lb.Epoch, ObservedAt: observed},
		closure: b, l: l, c: c, p: p, k: k, a: a, h: h,
	}}, b, nil
}

// ReleaseGlobal is the post-read bracket: it rechecks the handle's exact
// chain eligibility and, only when the same closure is still current, seals
// the observation opened by ObserveGlobal. Call it only after the native
// marker read for the returned closure succeeded. A foreign or zero handle,
// a changed closure or an unavailable primary seals nothing.
func (i VelocityNativeIssuer) ReleaseGlobal(ctx context.Context, h VelocityGlobalObservationHandle) (VelocityGlobalObservation, error) {
	if i.native == nil || h.state == nil || h.state.issuer != i.native {
		return VelocityGlobalObservation{}, ErrInvalidVelocityRecovery
	}
	s := h.state
	after, err := (VelocityNativeVerifier{nativeVerifier: i.native}).Eligibility(ctx, s.l, s.c, s.p, s.k, s.a, s.h)
	if err != nil {
		return VelocityGlobalObservation{}, err
	}
	if after != s.closure {
		return VelocityGlobalObservation{}, ErrVelocityRecoveryUnavailable
	}
	return VelocityGlobalObservation{state: &velocityGlobalObservation{issuer: i.native, binding: s.binding}}, nil
}

// GlobalObservation returns what an observation from exactly this verifier's
// native owner attests. A zero, foreign or other-graph observation is refused.
// It performs no IO and grants no acknowledgement.
func (v VelocityNativeVerifier) GlobalObservation(o VelocityGlobalObservation) (VelocityGlobalObservationBinding, error) {
	if v.nativeVerifier == nil || o.state == nil || o.state.issuer != v.nativeVerifier {
		return VelocityGlobalObservationBinding{}, ErrInvalidVelocityRecovery
	}
	return o.state.binding, nil
}

func (VelocityGlobalObservation) Format(s fmt.State, _ rune) { velocityRedacted(s) }
func (VelocityGlobalObservation) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (VelocityGlobalObservation) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

func (VelocityGlobalObservationHandle) Format(s fmt.State, _ rune) { velocityRedacted(s) }
func (VelocityGlobalObservationHandle) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (VelocityGlobalObservationHandle) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
