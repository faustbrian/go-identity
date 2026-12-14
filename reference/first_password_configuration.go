package reference

import (
	"crypto/subtle"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// FirstPasswordConfiguration opts into the native original-Email-OTP step-up
// issuer and keyed first-password consumer, without HTTP or cookie mutation.
// CodePolicy must select consuming-only email step-up. RequestKeys is a distinct
// Send namespace; Keyed owns its separate Set correlation. The graph supplies
// the actual OTP source store/profile, risk/delivery owners and envelope service.
// RetainedTokenKeys must match the selected OTP issuer and common session reader;
// FreshnessLimit only narrows the original native lifetime.
//
// Native.Issuer, Native.Counters and Native.Screening.Now must be absent. The
// graph binds its newly composed issuer, protected PostgreSQL counters and clock
// into the actual native consumer. Native screening retains mandatory HIBP and
// independent Set policy. No runtime owner can substitute another source. Keep
// keys/configuration available through native recovery; callbacks/dependencies
// remain bounded, concurrent-safe and caller-owned. Construction performs no IO.
type FirstPasswordConfiguration struct {
	CodePolicy        otp.AttemptPolicy
	RequestKeys       kernel.RequestKeyConfig
	RetainedTokenKeys map[uint32][]byte
	FreshnessLimit    time.Duration
	Native            passwordpg.FirstPasswordConfig
	Keyed             passwordpg.KeyedFirstPasswordConfig
	Counters          riskpg.Config
}

type firstPasswordState struct {
	issuer *otppg.FirstPasswordIssuer
	keyed  *passwordpg.KeyedFirstPasswordService
}

func validateFirstPasswordSelection(c StoreConfiguration) error {
	if c.FirstPassword == nil {
		return nil
	}
	if c.OTP == nil || c.OTP.Signin == nil || c.Session == nil || c.Delivery == nil || c.ProviderDiscovery != nil || c.OAuthWorkload != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return identity.InvalidInputError{Field: "reference_first_password"}
	}
	return nil
}

func composeFirstPassword(c StoreConfiguration, d ReferenceDependencies, base otppg.SendConfig, crypto *envelope.Service) (*firstPasswordState, error) {
	if c.FirstPassword == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_first_password"}
	if validateFirstPasswordSelection(c) != nil || d.PostgreSQL == nil || crypto == nil {
		return nil, invalid
	}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil {
		return nil, invalid
	}
	p, o := c.FirstPassword, c.OTP
	n := p.Native
	if n.Issuer != nil || n.Counters != nil || n.Screening.Now != nil || n.Coordinator.AdmissionPolicy == nil || n.Coordinator.QueryPolicy == nil ||
		n.Repository.MaximumDuration > o.Timeout || n.Coordinator.MaximumDuration > o.Timeout || n.Screening.Timeout > o.Timeout ||
		p.Counters.Schema != c.Velocity.Schema || !firstPasswordPoliciesMatch(c) ||
		p.RequestKeys.Namespace == o.RequestKeys.Namespace || p.RequestKeys.Namespace == p.Keyed.RequestKeys.Namespace || p.Keyed.RequestKeys.Namespace == o.RequestKeys.Namespace ||
		c.Session.Native.Execution.Repository != o.Signin.Session || n.AttemptKeyVersion == 0 || o.Codec.AttemptKeys[n.AttemptKeyVersion] == ([32]byte{}) || !firstPasswordSourceKeysMatch(c, p.RetainedTokenKeys) {
		return nil, invalid
	}
	// This selected source is the graph's real Email OTP issuer, never an
	// injected authenticated-session/password owner (native FirstPasswordIssuer).
	base.Session = nil
	base.Store.PreAuth, base.Store.PreAuthCookieKeys = sessionpg.Config{}, nil
	base.Policy, base.RequestKeys, base.PolicyID = p.CodePolicy, p.RequestKeys, n.PolicyID
	base.Coordinator, base.PolicyVersion = n.Coordinator, n.Coordinator.AdmissionPolicy.PolicyVersion
	issuer, err := otppg.NewFirstPasswordIssuer(d.PostgreSQL, otppg.FirstPasswordIssuerConfig{Send: base, Source: otppg.FirstPasswordSessionConfig{Store: o.Signin.Session, Profile: o.Signin.Profile, RetainedTokenKeys: p.RetainedTokenKeys, FreshnessLimit: p.FreshnessLimit}, ActionPolicy: *n.Coordinator.AdmissionPolicy}, crypto)
	if err != nil {
		return nil, invalid
	}
	counters, err := riskpg.NewRepository(p.Counters)
	if err != nil {
		return nil, invalid
	}
	n.Issuer, n.Counters, n.Screening.Now = issuer, counters, time.Now
	native, err := passwordpg.NewFirstPasswordService(d.PostgreSQL, n)
	if err != nil {
		return nil, invalid
	}
	keyed, err := passwordpg.NewKeyedFirstPasswordService(native, p.Keyed, keys)
	if err != nil {
		return nil, invalid
	}
	return &firstPasswordState{issuer: issuer, keyed: keyed}, nil
}

// Original OTP issuance, action authorization and protected counters retain
// independent revisions. Only exact selected owners may supply each policy.
func firstPasswordPoliciesMatch(c StoreConfiguration) bool {
	p, o := c.FirstPassword, c.OTP
	for _, policy := range []*kernel.CommandQueryPolicy{p.Native.Coordinator.AdmissionPolicy, p.Native.Coordinator.QueryPolicy, &p.RequestKeys.Policy, &p.Keyed.RequestKeys.Policy} {
		if policy == nil || policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return false
		}
	}
	if p.Counters.CommandCounters == nil || p.Counters.CommandCounters.Policy != c.Velocity.Native.Policy {
		return false
	}
	admitted, err := p.Counters.CommandCounters.Policy.Admit("identity.password.set")
	return err == nil && admitted.PolicyVersion == p.Counters.PolicyVersion
}

// Compare the native raw-key selection with the exact existing OTP issuer and
// common reader, without selecting a password workflow just to reuse its keys.
func firstPasswordSourceKeysMatch(c StoreConfiguration, keys map[uint32][]byte) bool {
	if c.Session == nil || c.OTP == nil || c.OTP.Signin == nil || len(keys) == 0 || len(keys) > 8 {
		return false
	}
	probe, err := session.ParseToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	if err != nil {
		return false
	}
	expected, err := probe.Digest(c.OTP.Signin.Issuer.LookupKey, "reference-first-password-keys")
	if err != nil {
		return false
	}
	current := false
	for version, raw := range keys {
		key, err := session.NewDigestKey(version, raw)
		if err != nil {
			return false
		}
		actual, err := probe.Digest(key, "reference-first-password-keys")
		if err != nil {
			return false
		}
		matched := false
		for _, retained := range c.Session.Native.Validation.LookupKeys {
			read, err := probe.Digest(retained, "reference-first-password-keys")
			if err == nil && actual.KeyVersion == read.KeyVersion && subtle.ConstantTimeCompare(actual.Sum[:], read.Sum[:]) == 1 {
				matched = true
			}
		}
		if !matched {
			return false
		}
		if actual.KeyVersion == expected.KeyVersion && subtle.ConstantTimeCompare(actual.Sum[:], expected.Sum[:]) == 1 {
			current = true
		}
	}
	return current
}

func (FirstPasswordConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.FirstPasswordConfiguration(redacted)"))
}
func (FirstPasswordConfiguration) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (FirstPasswordConfiguration) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
