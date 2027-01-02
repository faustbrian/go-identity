package reference

import (
	"fmt"
	"log/slog"
	"slices"

	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
)

// CounterKeyMismatchError refuses a graph in which two selected owners charge
// the same counted operation with different counter key material. The counter
// key history keeps one key set per tenant and operation, so the second
// owner's charge could never succeed; composition refuses it instead.
type CounterKeyMismatchError struct {
	// Operation is the counted operation both owners charge.
	Operation string
	// First and Second name the two owners' configuration fields.
	First, Second string
}

func (e CounterKeyMismatchError) Error() string {
	return "reference: " + e.First + " and " + e.Second + " charge " + e.Operation + " with different counter keys"
}

type counterKeyOwner struct {
	name       string
	counters   riskpg.Config
	operations []string
}

// Format omits the owner's counter configuration, which holds key material.
func (counterKeyOwner) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.counterKeyOwner(redacted)"))
}

// LogValue redacts structured diagnostics.
func (counterKeyOwner) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// MarshalJSON refuses implicit export of the owner's key material.
func (counterKeyOwner) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText refuses implicit export of the owner's key material.
func (counterKeyOwner) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// counterKeyOwners lists the selected owners whose command counters charge an
// operation another owner may also charge, with the operations each charges.
func counterKeyOwners(c StoreConfiguration) []counterKeyOwner {
	var owners []counterKeyOwner
	add := func(name string, counters riskpg.Config, operations ...string) {
		if counters.CommandCounters != nil {
			owners = append(owners, counterKeyOwner{name: name, counters: counters, operations: operations})
		}
	}
	const (
		enable   = "identity.mfa.enable"
		otpSend  = "identity.mfa.otp-send"
		otpCheck = "identity.mfa.otp-verify"
		totp     = "identity.mfa.totp-verify"
		recovery = "identity.mfa.recovery-use"
	)
	if c.MFAEnrollment != nil {
		add("MFAEnrollment", c.MFAEnrollment.Native.Counters, enable)
	}
	if c.MFAOTPEnrollment != nil {
		add("MFAOTPEnrollment", c.MFAOTPEnrollment.Native.Counters, enable, otpSend, otpCheck)
	}
	if p := c.PasswordSignin; p != nil {
		if p.OTP != nil {
			add("PasswordSignin.OTP", p.OTP.Counters, otpSend, otpCheck)
		}
		if p.TOTP != nil {
			add("PasswordSignin.TOTP", p.TOTP.Counters, totp)
		}
		if p.Recovery != nil {
			add("PasswordSignin.Recovery", p.Recovery.Counters, recovery)
		}
	}
	if c.Passkey != nil && c.Passkey.TOTP != nil {
		add("Passkey.TOTP", c.Passkey.TOTP.Completion.Counters, totp)
	}
	if c.MagicLink != nil && c.MagicLink.TOTP != nil {
		add("MagicLink.TOTP", c.MagicLink.TOTP.Counters, totp)
	}
	if c.PasswordSignup != nil && c.PasswordSignup.VerificationTOTP != nil {
		add("PasswordSignup.VerificationTOTP", c.PasswordSignup.VerificationTOTP.Counters, totp)
	}
	if c.Username != nil && c.Username.TOTP != nil {
		add("Username.TOTP", c.Username.TOTP.Completion.Counters, totp)
	}
	if c.PhoneSignin != nil && c.PhoneSignin.TOTP != nil {
		add("PhoneSignin.TOTP", c.PhoneSignin.TOTP.Completion.Counters, totp)
	}
	if c.PhoneOTPSignin != nil && c.PhoneOTPSignin.TOTP != nil {
		add("PhoneOTPSignin.TOTP", c.PhoneOTPSignin.TOTP.Completion.Counters, totp)
	}
	if s := c.SocialOAuth; s != nil && s.Signin != nil && s.Signin.MFA != nil {
		add("SocialOAuth.Signin.MFA.Completion", s.Signin.MFA.Completion.Counters, totp)
		if s.Signin.MFA.Recovery != nil {
			add("SocialOAuth.Signin.MFA.Recovery", s.Signin.MFA.Recovery.Counters, recovery)
		}
	}
	return owners
}

// requireConsistentCounterKeys refuses a selection in which two owners that
// charge one counted operation hold different counter key material, naming
// both owners and the operation. Owners of disjoint operations may differ.
func requireConsistentCounterKeys(c StoreConfiguration) error {
	owners := counterKeyOwners(c)
	for i := range owners {
		for j := i + 1; j < len(owners); j++ {
			a, b := owners[i], owners[j]
			for _, operation := range a.operations {
				if !slices.Contains(b.operations, operation) {
					continue
				}
				if !risk.SameCounterDigestKeys(a.counters.CommandCounters.Keys, b.counters.CommandCounters.Keys) {
					return CounterKeyMismatchError{Operation: operation, First: a.name, Second: b.name}
				}
			}
		}
	}
	return nil
}
