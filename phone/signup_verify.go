package phone

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
)

// SignupVerifier separately selects public phone-signup completion and original
// code-free recovery. Verify must authenticate original cookie/Send custody and
// atomically consume the challenge and pre-auth transaction with account,
// session, audit and command effects. After ambiguity use RecoverVerify with
// the original correlation, never another code submission. Recovery returns
// authorized history, not credentials or renewed authority. Results preserve
// the OTP owner's reveal-once issuance and unknown-outcome contract.
//
// ResolvePhoneSignupVerifySource authenticates that same original custody and
// current primary authority for internal transport admission, without code
// comparison, attempt debit, command creation or mutation. It must not be a
// discovery endpoint. Its result is not clearance: Verify independently checks
// current authority and original validity after admission. Calls must honor
// bounded contexts and support concurrent callers; this port enables no backend.
type SignupVerifier interface {
	Verify(context.Context, SignupVerifyRequest) (otp.SigninResult, error)
	RecoverVerify(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error)
	ResolvePhoneSignupVerifySource(context.Context, SignupVerifySourceRequest) (SignupVerifySource, error)
}

// SignupVerifyRequest submits the original signup SMS and actual pre-auth
// cookie. Caller is trusted service-account ingress context for
// identity.phone.verify, not authentication evidence. No field selects an
// account, destination, policy, remember choice, attempt or session. The native
// OTP owner validates opaque Code before metering or comparison. Do not mutate
// Caller collections during the call; never log or serialize the projection.
type SignupVerifyRequest struct {
	TenantID      identity.TenantID
	Caller        authorization.DecisionContext
	Flow          otp.SendFlow
	SendCommandID identity.CommandID
	Code          auth.OneTimeCode
}

// Validate checks bounded original public scope, not possession, code validity,
// current authority, signup eligibility or challenge state.
func (r SignupVerifyRequest) Validate() error {
	return (SignupVerifySourceRequest{TenantID: r.TenantID, Caller: r.Caller,
		Flow: r.Flow, SendCommandID: r.SendCommandID}).Validate()
}

// SignupVerifySourceRequest selects the original signup Send with the same
// actual pre-auth cookie and trusted caller. It accepts no code, user,
// destination, attempt identity or replacement policy. Do not mutate Caller
// collections during the call. Its fields alone establish no authority.
type SignupVerifySourceRequest struct {
	TenantID      identity.TenantID
	Caller        authorization.DecisionContext
	Flow          otp.SendFlow
	SendCommandID identity.CommandID
}

// Validate checks bounded selection and exact public signup action only.
// Authenticated-session continuations and self-user callers are not signup.
func (r SignupVerifySourceRequest) Validate() error {
	if !boundedVerificationCaller(r.Caller) || r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount ||
		r.Caller.Request.Action != "identity.phone.verify" {
		return ErrInvalidVerification
	}
	base := otp.SigninSourceRequest{TenantID: r.TenantID, Caller: r.Caller, Flow: r.Flow, SendCommandID: r.SendCommandID}
	if err := base.Validate(); err != nil {
		return ErrInvalidVerification
	}
	return nil
}

// SignupVerifySourceBindings is an explicit sensitive native-reader projection,
// never a response, log or metric payload. PreAuthTransactionID, SendCommandID
// and ChallengeID retain separate original identities; a challenge need not use
// its Send command as its ID. Signup must be true, Purpose phone-verification
// and Channel SMS. Only the native reader establishes that provenance from the
// authenticated original continuation; constructing these fields cannot do so.
// IssuedAt/ExpiresAt retain the original absolute challenge instants, not a
// fresh admission lease. No destination, new account or authority is projected.
type SignupVerifySourceBindings struct {
	TenantID             identity.TenantID
	PreAuthTransactionID identity.PreAuthTransactionID
	SendCommandID        identity.CommandID
	ChallengeID          string
	Purpose              otp.Purpose
	Channel              otp.Channel
	Signup               bool
	IssuedAt, ExpiresAt  time.Time
}

// SignupVerifySource retains immutable code-free source scope. Zero is invalid;
// copies support concurrent reads and own no resources or authority lease.
// Closure custody prevents nested diagnostics traversing retained identities.
type SignupVerifySource struct {
	read func() SignupVerifySourceBindings
}

// NewSignupVerifySource validates structure without IO, authentication, clock
// reads or renewal. Challenge IDs use the OTP DigestScopeSpec's 1..256 UTF-8
// byte/no-control bound. Times use the OTP Challenge's nonzero, year 1..9999,
// microsecond-precision bound and must form a positive window. UTC normalization
// preserves the exact instants; only native admission checks present validity.
func NewSignupVerifySource(b SignupVerifySourceBindings) (SignupVerifySource, error) {
	if !verificationText(string(b.TenantID), 128) || !verificationText(b.ChallengeID, 256) ||
		!b.Signup || b.Purpose != otp.PurposePhoneVerification || b.Channel != otp.ChannelSMS {
		return SignupVerifySource{}, ErrInvalidVerification
	}
	if _, err := identity.ParsePreAuthTransactionID(string(b.PreAuthTransactionID)); err != nil {
		return SignupVerifySource{}, ErrInvalidVerification
	}
	if _, err := identity.ParseCommandID(string(b.SendCommandID)); err != nil {
		return SignupVerifySource{}, ErrInvalidVerification
	}
	if !signupVerifySourceTime(b.IssuedAt) || !signupVerifySourceTime(b.ExpiresAt) || !b.ExpiresAt.After(b.IssuedAt) {
		return SignupVerifySource{}, ErrInvalidVerification
	}
	b.IssuedAt, b.ExpiresAt = b.IssuedAt.UTC(), b.ExpiresAt.UTC()
	return SignupVerifySource{read: func() SignupVerifySourceBindings { return b }}, nil
}

func signupVerifySourceTime(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999 && t.Nanosecond()%1000 == 0
}

// Bindings returns an independent scalar copy, not permission to consume a
// challenge or evidence that the source remains currently executable.
func (s SignupVerifySource) Bindings() (SignupVerifySourceBindings, error) {
	if s.read == nil {
		return SignupVerifySourceBindings{}, ErrInvalidVerification
	}
	return s.read(), nil
}

// Format redacts original cookie, code and selection for every formatting verb.
func (SignupVerifyRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("phone.SignupVerifyRequest(redacted)"))
}

// MarshalJSON denies implicit submission disclosure.
func (SignupVerifyRequest) MarshalJSON() ([]byte, error) { return nil, ErrVerificationDisclosure }

// MarshalText denies implicit submission disclosure, including map keys.
func (SignupVerifyRequest) MarshalText() ([]byte, error) { return nil, ErrVerificationDisclosure }

// LogValue redacts original submission diagnostics.
func (SignupVerifyRequest) LogValue() slog.Value {
	return slog.StringValue("phone.SignupVerifyRequest(redacted)")
}

// Format redacts original cookie and source selection for every formatting verb.
func (SignupVerifySourceRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("phone.SignupVerifySourceRequest(redacted)"))
}

// MarshalJSON denies implicit source-selection disclosure.
func (SignupVerifySourceRequest) MarshalJSON() ([]byte, error) { return nil, ErrVerificationDisclosure }

// MarshalText denies implicit source-selection disclosure, including map keys.
func (SignupVerifySourceRequest) MarshalText() ([]byte, error) { return nil, ErrVerificationDisclosure }

// LogValue redacts source-selection diagnostics.
func (SignupVerifySourceRequest) LogValue() slog.Value {
	return slog.StringValue("phone.SignupVerifySourceRequest(redacted)")
}

// Format redacts retained source identifiers and instants.
func (SignupVerifySourceBindings) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("phone.SignupVerifySourceBindings(redacted)"))
}

// MarshalJSON denies implicit original-source disclosure.
func (SignupVerifySourceBindings) MarshalJSON() ([]byte, error) {
	return nil, ErrVerificationDisclosure
}

// MarshalText denies implicit original-source disclosure, including map keys.
func (SignupVerifySourceBindings) MarshalText() ([]byte, error) {
	return nil, ErrVerificationDisclosure
}

// LogValue redacts retained source diagnostics.
func (SignupVerifySourceBindings) LogValue() slog.Value {
	return slog.StringValue("phone.SignupVerifySourceBindings(redacted)")
}

// Format redacts immutable source custody for every formatting verb.
func (SignupVerifySource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("phone.SignupVerifySource(redacted)"))
}

// MarshalJSON denies implicit retained-source disclosure.
func (SignupVerifySource) MarshalJSON() ([]byte, error) { return nil, ErrVerificationDisclosure }

// MarshalText denies implicit retained-source disclosure, including map keys.
func (SignupVerifySource) MarshalText() ([]byte, error) { return nil, ErrVerificationDisclosure }

// LogValue redacts immutable source diagnostics.
func (SignupVerifySource) LogValue() slog.Value {
	return slog.StringValue("phone.SignupVerifySource(redacted)")
}
