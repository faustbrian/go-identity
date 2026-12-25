package postgres

import (
	"context"
	"crypto/hmac"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
)

// Freeze only the existing native pre-auth owner and immutable startup policy.
// Closure custody prevents enclosing diagnostics from traversing retained keys.
// This profile enables no public workflow or new admission authority.
type phoneSignupSendProfile struct {
	read func() phoneSignupSendProfileState
}

type phoneSignupSendProfileState struct {
	preauth       *preAuthProfile
	numberPolicy  phone.NumberPolicy
	identifierKey [32]byte
	policy        otp.AttemptPolicy
}

func newPhoneSignupSendProfile(owner *Contributor, policy *phone.NumberPolicy, identifierKey [32]byte) (*phoneSignupSendProfile, error) {
	if owner == nil || owner.preauth == nil || owner.send == nil || policy == nil ||
		policy.Profile() != phone.CurrentNumberProfile() || identifierKey == ([32]byte{}) {
		return nil, ErrInvalidConfiguration
	}
	code, checks, err := owner.send.policy.Bindings()
	if err != nil || code.Purpose != otp.PurposePhoneVerification || checks.Enabled ||
		code.TTL%time.Microsecond != 0 || code.ResendInterval%time.Microsecond != 0 {
		return nil, ErrInvalidConfiguration
	}
	state := phoneSignupSendProfileState{preauth: owner.preauth, numberPolicy: *policy,
		identifierKey: identifierKey, policy: owner.send.policy}
	return &phoneSignupSendProfile{read: func() phoneSignupSendProfileState { return state }}, nil
}

// The original snapshot is not active-state or availability clearance. Later
// preparation and Apply must compare this same original pre-auth in Work and
// obtain the exact protected phone-number selection before generating/sending.
type phoneSignupOriginalPreparation struct {
	read func() phoneSignupOriginalPreparationState
}

type phoneSignupOriginalPreparationState struct {
	original            session.PreAuthTransaction
	number              phone.Number
	continuation        otp.Continuation
	issuedAt, expiresAt time.Time
}

func (p phoneSignupOriginalPreparation) state() phoneSignupOriginalPreparationState {
	if p.read == nil {
		return phoneSignupOriginalPreparationState{}
	}
	return p.read()
}

// Original must be the actual snapshot from the native pre-auth reader. At is
// its request's primary database instant, never caller time. Public input has
// no commitment, policy, remember or expiry override. This bounded verification
// runs before directory/recipient discovery, risk or acknowledged generation;
// it performs no IO, callback, durable write, active-state admission or entropy.
func (p *phoneSignupSendProfile) prepareOriginal(ctx context.Context, binding identity.CommandBinding, destination otp.DestinationInput, original session.PreAuthTransaction, cookie bearer.BearerCredential, at time.Time) (phoneSignupOriginalPreparation, error) {
	deny := func() (phoneSignupOriginalPreparation, error) {
		return phoneSignupOriginalPreparation{}, identity.ForbiddenError{}
	}
	if ctx == nil || p == nil || p.read == nil {
		return phoneSignupOriginalPreparation{}, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return phoneSignupOriginalPreparation{}, err
	}
	if !phoneSignupSendBinding(binding) || !nativeTime(at) {
		return deny()
	}
	if _, err := authenticateOriginalPreAuth(ctx, p.read().preauth, original, cookie); err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return phoneSignupOriginalPreparation{}, cause
		}
		return deny()
	}
	flow, number, err := p.checkOriginalTarget(ctx, binding.TenantID, identity.PreAuthTransactionID(binding.AnonymousFlowID), binding.PolicyVersion, destination, original, at)
	if err != nil {
		return phoneSignupOriginalPreparation{}, err
	}
	continuation, err := otp.NewPhoneSignupContinuation(otp.DigestScopeSpec{TenantID: string(binding.TenantID),
		Purpose: otp.PurposePhoneVerification, Channel: otp.ChannelSMS, Destination: destination,
		ChallengeID: string(binding.CommandID), TargetID: "identity.phone.verify", PolicyVersion: binding.PolicyVersion,
		Generation: 1}, original, flow.Binding.Intent.Remember)
	if err != nil {
		return deny()
	}
	policy, _, _ := p.read().policy.Bindings()
	expiresAt := at.Add(policy.TTL)
	if flow.Binding.ExpiresAt.Before(expiresAt) {
		expiresAt = flow.Binding.ExpiresAt
	}
	expiresAt = expiresAt.UTC().Truncate(time.Microsecond)
	if !phoneSignupSendFlow(binding, continuation, at, expiresAt) {
		return deny()
	}
	if err := ctx.Err(); err != nil {
		return phoneSignupOriginalPreparation{}, err
	}
	result := phoneSignupOriginalPreparationState{original: original, number: number,
		continuation: continuation, issuedAt: at, expiresAt: expiresAt}
	return phoneSignupOriginalPreparation{read: func() phoneSignupOriginalPreparationState { return result }}, nil
}

// Request-key preparation receives only a keyed bearer commitment. This pure
// target check grants no possession or current-state clearance. The public Send
// entry authenticates the actual cookie before key resolution, and restored
// input authenticates it again before risk or acknowledged generation.
func (p *phoneSignupSendProfile) checkOriginalTarget(ctx context.Context, tenant identity.TenantID, id identity.PreAuthTransactionID, policyVersion uint64, destination otp.DestinationInput, original session.PreAuthTransaction, at time.Time) (session.PreAuthTransactionSpec, phone.Number, error) {
	deny := func() (session.PreAuthTransactionSpec, phone.Number, error) {
		return session.PreAuthTransactionSpec{}, phone.Number{}, identity.ForbiddenError{}
	}
	if ctx == nil || p == nil || p.read == nil {
		return deny()
	}
	if err := ctx.Err(); err != nil {
		return session.PreAuthTransactionSpec{}, phone.Number{}, err
	}
	flow, err := original.Bindings()
	if err != nil || !nativeTime(at) || flow.Binding.ID != id || flow.Binding.Intent.TenantID != tenant ||
		flow.Binding.Intent.Purpose != session.PreAuthSessionIssuance || flow.Binding.Intent.Action != "identity.phone.verify" ||
		flow.Binding.Intent.PolicyVersion != policyVersion || flow.Binding.Intent.IdentifierBinding == ([32]byte{}) ||
		original.Check(at, flow.Binding, flow.Cookie) != nil {
		return deny()
	}
	state := p.read()
	number, err := state.numberPolicy.Canonicalize(ctx, destination.Value())
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return session.PreAuthTransactionSpec{}, phone.Number{}, cause
		}
		return deny()
	}
	canonical, err := number.Record()
	if err != nil || canonical.E164 != destination.Value() {
		return deny()
	}
	commitment, err := phone.SignupIdentifierBinding(number, tenant, state.identifierKey[:])
	if err != nil || !hmac.Equal(commitment[:], flow.Binding.Intent.IdentifierBinding[:]) {
		return deny()
	}
	return flow, number, ctx.Err()
}
