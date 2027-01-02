package reference

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
)

// counterKeyOwnerFields selects each owner on its own, its counters bound to
// keys; every owner of the matrix is reachable by name.
func counterKeyOwnerFields() map[string]func(*StoreConfiguration, riskpg.Config) {
	return map[string]func(*StoreConfiguration, riskpg.Config){
		"MFAEnrollment": func(c *StoreConfiguration, r riskpg.Config) {
			c.MFAEnrollment = &MFAEnrollmentConfiguration{Native: mfapg.TOTPEnrollmentConfig{Counters: r}}
		},
		"MFAOTPEnrollment": func(c *StoreConfiguration, r riskpg.Config) {
			c.MFAOTPEnrollment = &MFAOTPEnrollmentConfiguration{Native: mfapg.OTPEnrollmentConfig{Counters: r}}
		},
		"PasswordSignin.OTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.passwordSignin().OTP = &PasswordOTPConfiguration{Counters: r}
		},
		"PasswordSignin.TOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.passwordSignin().TOTP = &PasswordTOTPConfiguration{Counters: r}
		},
		"PasswordSignin.Recovery": func(c *StoreConfiguration, r riskpg.Config) {
			c.passwordSignin().Recovery = &PasswordRecoveryConfiguration{Counters: r}
		},
		"Passkey.TOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.Passkey = &PasskeyConfiguration{TOTP: &PasskeyTOTPConfiguration{Completion: MagicLinkTOTPConfiguration{Counters: r}}}
		},
		"MagicLink.TOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.MagicLink = &MagicLinkConfiguration{TOTP: &MagicLinkTOTPConfiguration{Counters: r}}
		},
		"PasswordSignup.VerificationTOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.PasswordSignup = &PasswordSignupConfiguration{VerificationTOTP: &VerificationTOTPConfiguration{Counters: r}}
		},
		"Username.TOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.Username = &UsernameConfiguration{TOTP: &UsernameTOTPConfiguration{Completion: PasswordTOTPConfiguration{Counters: r}}}
		},
		"PhoneSignin.TOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.PhoneSignin = &PhoneSigninConfiguration{TOTP: &PhoneTOTPConfiguration{Completion: PasswordTOTPConfiguration{Counters: r}}}
		},
		"PhoneOTPSignin.TOTP": func(c *StoreConfiguration, r riskpg.Config) {
			c.PhoneOTPSignin = &PhoneOTPSigninConfiguration{TOTP: &PhoneOTPTOTPConfiguration{Completion: MagicLinkTOTPConfiguration{Counters: r}}}
		},
		"SocialOAuth.Signin.MFA.Completion": func(c *StoreConfiguration, r riskpg.Config) {
			c.socialMFA().Completion = MagicLinkTOTPConfiguration{Counters: r}
		},
		"SocialOAuth.Signin.MFA.Recovery": func(c *StoreConfiguration, r riskpg.Config) {
			c.socialMFA().Recovery = &PasswordRecoveryConfiguration{Counters: r}
		},
	}
}

func (c *StoreConfiguration) socialMFA() *SocialOAuthMFAConfiguration {
	if c.SocialOAuth == nil {
		c.SocialOAuth = &SocialOAuthConfiguration{}
	}
	if c.SocialOAuth.Signin == nil {
		c.SocialOAuth.Signin = &SocialOAuthSigninConfiguration{}
	}
	if c.SocialOAuth.Signin.MFA == nil {
		c.SocialOAuth.Signin.MFA = &SocialOAuthMFAConfiguration{}
	}
	return c.SocialOAuth.Signin.MFA
}

func (c *StoreConfiguration) passwordSignin() *PasswordSigninConfiguration {
	if c.PasswordSignin == nil {
		c.PasswordSignin = &PasswordSigninConfiguration{}
	}
	return c.PasswordSignin
}

// Every pair of owners that charge one counted operation is refused at
// composition when their counter keys differ, naming both owners and the
// operation, and accepted when they share keys. Owners of disjoint operations
// may hold different keys.
func TestCounterKeyConsistencyRefusesEachOwnerPair(t *testing.T) {
	key := func(b byte) []risk.CounterDigestKey {
		k, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{b}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return []risk.CounterDigestKey{k}
	}
	counters := func(keys []risk.CounterDigestKey) riskpg.Config {
		return riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Keys: keys}}
	}
	fields := counterKeyOwnerFields()
	// The owners requireConsistentCounterKeys knows, read from a selection
	// with every owner present, so a new owner without a row fails here.
	var all StoreConfiguration
	for _, set := range fields {
		set(&all, counters(key(1)))
	}
	owners := counterKeyOwners(all)
	if len(owners) != len(fields) {
		t.Fatal("the owner matrix and counterKeyOwners disagree", len(owners), len(fields))
	}
	if err := requireConsistentCounterKeys(all); err != nil {
		t.Fatal("owners sharing one key set were refused", err)
	}
	pairs := 0
	for i := range owners {
		for j := i + 1; j < len(owners); j++ {
			a, b := owners[i], owners[j]
			shared := ""
			for _, op := range a.operations {
				for _, other := range b.operations {
					if op == other && shared == "" {
						shared = op
					}
				}
			}
			setA, okA := fields[a.name]
			setB, okB := fields[b.name]
			if !okA || !okB {
				t.Fatal("an owner has no matrix row", a.name, b.name)
			}
			var c StoreConfiguration
			setA(&c, counters(key(1)))
			setB(&c, counters(key(2)))
			err := requireConsistentCounterKeys(c)
			if shared == "" {
				if err != nil {
					t.Error("owners of disjoint operations were refused", a.name, b.name, err)
				}
				continue
			}
			pairs++
			var mismatch CounterKeyMismatchError
			if !errors.As(err, &mismatch) || mismatch.Operation != shared ||
				!(mismatch.First == a.name && mismatch.Second == b.name || mismatch.First == b.name && mismatch.Second == a.name) {
				t.Error("owners charging one operation with different keys were not refused by name", a.name, b.name, shared, err)
			}
		}
	}
	if pairs == 0 {
		t.Fatal("no owner pair shares an operation")
	}
	t.Log(pairs, "owner pairs charge a shared operation")
}

// An owner holds counter key material, so it formats only as its redacted
// name, logs as redacted and refuses every serialization.
func TestCounterKeyOwnerRedactsItsKeyMaterial(t *testing.T) {
	k, err := risk.NewCounterDigestKey(1, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	owner := counterKeyOwner{name: "MFAEnrollment", counters: riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Keys: []risk.CounterDigestKey{k}}}, operations: []string{"identity.mfa.enable"}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, owner); got != "reference.counterKeyOwner(redacted)" {
			t.Errorf("%s formatted the owner as %q", verb, got)
		}
	}
	if got := owner.LogValue(); got.Kind() != slog.KindString || got.String() != "[REDACTED]" {
		t.Error("the owner logged", got)
	}
	if out, err := json.Marshal(owner); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Error("the owner JSON-encoded", err)
	}
	if out, err := owner.MarshalText(); out != nil || !errors.Is(err, session.ErrSecretSerialization) {
		t.Error("the owner text-encoded", err)
	}
}
