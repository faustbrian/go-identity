package risk

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"time"
)

// CaptchaSecretVerifierProfile is the provider-owned immutable reCAPTCHA-v3
// transport/verifier snapshot. It contains no credential and is never an event
// payload. The provider adapter alone projects its actual configured fields.
type CaptchaSecretVerifierProfile struct {
	Provider, Site, APIProfile, ConfigurationVersion string
	API, Version, Tier                               string
	Endpoint, UserAgent                              string
	ResponseBytes                                    int64
	Hostnames                                        []string
	ExpectedAction                                   string
	MaxTokenBytes, MaxConcurrent                     int
	Lifetime, ChallengeMaxAge, Timeout               time.Duration
}

func (p CaptchaSecretVerifierProfile) valid() bool {
	if p.Provider != "recaptcha" || p.API != "classic_siteverify" || p.Version != "v3" || p.Tier != "standard" || p.APIProfile != "classic_siteverify/v3" {
		return false
	}
	if p.Endpoint != "https://www.google.com/recaptcha/api/siteverify" || !secretVerifierUserAgent(p.UserAgent) || p.ResponseBytes < 1024 || p.ResponseBytes > 64<<10 {
		return false
	}
	if !captchaASCII(p.Site, 512) || !scopeID(p.ConfigurationVersion) || len(p.ConfigurationVersion) > 64 || len(p.Hostnames) < 1 || len(p.Hostnames) > 32 || !captchaASCII(p.ExpectedAction, 64) {
		return false
	}
	if p.MaxTokenBytes < 1 || p.MaxTokenBytes > 8192 || p.MaxConcurrent < 1 || p.MaxConcurrent > 256 {
		return false
	}
	if p.Lifetime < time.Second || p.Lifetime > 2*time.Minute || p.ChallengeMaxAge < time.Second || p.ChallengeMaxAge > 2*time.Minute || p.Timeout < time.Second || p.Timeout > 15*time.Second {
		return false
	}
	for i, host := range p.Hostnames {
		if !captchaHostname(host) || slices.Contains(p.Hostnames[:i], host) {
			return false
		}
	}
	for _, b := range []byte(p.ExpectedAction) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '/' || b == '_') {
			return false
		}
	}
	return true
}

func secretVerifierUserAgent(value string) bool {
	if len(value) < 1 || len(value) > 256 {
		return false
	}
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}
func (p CaptchaSecretVerifierProfile) fields() []string {
	fields := []string{p.Provider, p.Site, p.APIProfile, p.ConfigurationVersion, p.API, p.Version, p.Tier, p.Endpoint, p.UserAgent, strconv.FormatInt(p.ResponseBytes, 10), p.ExpectedAction, strconv.Itoa(p.MaxTokenBytes), strconv.Itoa(p.MaxConcurrent), strconv.FormatInt(int64(p.Lifetime), 10), strconv.FormatInt(int64(p.ChallengeMaxAge), 10), strconv.FormatInt(int64(p.Timeout), 10), strconv.Itoa(len(p.Hostnames))}
	return append(fields, p.Hostnames...)
}

// CaptchaProviderCredential is opaque restricted native credential custody.
// It retains only scoped keyed identities and copied non-secret configuration,
// never credential bytes. It is not public evidence or mutation permission.
type CaptchaProviderCredential struct {
	state *captchaProviderCredentialState
}
type captchaProviderCredentialState struct {
	profile           CaptchaSecretVerifierProfile
	key               EvidenceKey
	secretID, binding [32]byte
}

// NewCaptchaProviderCredential is the trusted provider-owner bridge. The actual
// immutable adapter calls it with its OWN bounded secret and profile. Secret is
// borrowed synchronously, not retained or returned. No callback identity, free
// version label or unkeyed public secret digest establishes this custody.
func (k EvidenceKey) NewCaptchaProviderCredential(p CaptchaSecretVerifierProfile, secret []byte) (CaptchaProviderCredential, error) {
	if k.version == 0 || k.signing == ([32]byte{}) || k.digest == ([32]byte{}) || !p.valid() || len(secret) < 1 || len(secret) > 4096 {
		return CaptchaProviderCredential{}, ErrInvalidPolicy
	}
	for _, b := range secret {
		if b < 33 || b > 126 {
			return CaptchaProviderCredential{}, ErrInvalidPolicy
		}
	}
	mac := hmac.New(sha256.New, k.digest[:])
	_, _ = mac.Write([]byte("identity-captcha-provider-credential-v1\x00"))
	for _, field := range []string{p.Provider, p.Site, p.APIProfile, p.ConfigurationVersion, p.API, p.Version, p.Tier} {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(field)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(field))
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(secret)))
	_, _ = mac.Write(size[:])
	_, _ = mac.Write(secret)
	var secretID [32]byte
	copy(secretID[:], mac.Sum(nil))
	fields := append(p.fields(), base64.RawURLEncoding.EncodeToString(secretID[:]))
	binding := evidenceMAC(k.digest, "identity-captcha-provider-binding-v1", fields)
	p.Hostnames = slices.Clone(p.Hostnames)
	return CaptchaProviderCredential{state: &captchaProviderCredentialState{profile: p, key: k, secretID: secretID, binding: binding}}, nil
}

// CaptchaSecretVerifierOwner is trusted adapter code, never request input.
// The same immutable owner supplies actual credential custody and Observe;
// callers cannot separately pair one provider's credential with another callback.
// Custody projection performs no provider IO; Observe retains existing bounds.
type CaptchaSecretVerifierOwner interface {
	CaptchaSecretCredential(EvidenceKey) (CaptchaProviderCredential, error)
	Observe(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error)
}

// CaptchaSecretVerifier owns one immutable provider-bound runtime handle.
// Zero is inactive. Native custody detaches the callback without changing its
// identities. It owns no reload registry, transaction or provider account.
type CaptchaSecretVerifier struct{ state *captchaSecretVerifierState }
type captchaSecretVerifierState struct {
	credential CaptchaProviderCredential
	observe    func(context.Context, CaptchaVerificationRequest) (CaptchaObservation, error)
}

// BindCaptchaSecretVerifier takes exactly one provider owner, never a callback
// plus claimed credential. Official reCAPTCHA Client.SecretVerifier uses this
// bridge; custom owners are trusted provider adapters with the same contract.
func (k EvidenceKey) BindCaptchaSecretVerifier(owner CaptchaSecretVerifierOwner) (CaptchaSecretVerifier, error) {
	if owner == nil {
		return CaptchaSecretVerifier{}, ErrInvalidPolicy
	}
	v := reflect.ValueOf(owner)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		if v.IsNil() {
			return CaptchaSecretVerifier{}, ErrInvalidPolicy
		}
	}
	credential, err := owner.CaptchaSecretCredential(k)
	if err != nil || credential.state == nil || credential.state.key != k {
		return CaptchaSecretVerifier{}, ErrInvalidPolicy
	}
	return CaptchaSecretVerifier{state: &captchaSecretVerifierState{credential: credential, observe: owner.Observe}}, nil
}

func (s CaptchaSecretVerifier) matches(c CaptchaEvidenceIssuerConfig, runtime bool) bool {
	if s.state == nil || s.state.credential.state == nil || c.Replay.state == nil || runtime && s.state.observe == nil || len(c.Keys) != 1 {
		return false
	}
	a := s.state.credential.state
	p, r := a.profile, c.Replay.state.config
	if c.Keys[0] != a.key || p.Provider != r.Provider || p.Site != r.Site || p.APIProfile != r.APIProfile || p.ConfigurationVersion != r.ConfigurationVersion {
		return false
	}
	if p.API != c.API || p.Version != c.Version || p.Tier != c.Tier || !slices.Equal(p.Hostnames, c.Hostnames) || len(c.Origins) != 0 || p.ExpectedAction != c.ExpectedAction {
		return false
	}
	if p.MaxTokenBytes != r.MaxTokenBytes || p.Lifetime != c.Lifetime || p.ChallengeMaxAge != c.ChallengeMaxAge || p.Timeout != c.Timeout {
		return false
	}
	return c.Capabilities == (CaptchaCapabilities{Hostname: true, Action: true, Score: true, ChallengeTime: true})
}
func (s CaptchaSecretVerifier) detached() CaptchaSecretVerifier {
	if s.state == nil {
		return s
	}
	return CaptchaSecretVerifier{state: &captchaSecretVerifierState{credential: s.state.credential}}
}

// ValidateProviderSecretRotation checks one genuine credential-only successor.
// Provider settings, policy/evidence/replay key custody and namespace are exact;
// changing a label, risk setting or replay key cannot impersonate this event.
func (c CaptchaEvidenceCustody) ValidateProviderSecretRotation(next CaptchaEvidenceCustody) error {
	if c.state == nil || next.state == nil || c.state.config.SecretVerifier.state == nil || next.state.config.SecretVerifier.state == nil {
		return ErrInvalidPolicy
	}
	a, b := c.state.config, next.state.config
	old, new := a.SecretVerifier.state.credential.state, b.SecretVerifier.state.credential.state
	if old == nil || new == nil || old.key != new.key || old.secretID == new.secretID || !slices.Equal(old.profile.fields(), new.profile.fields()) || c.ValidateConfiguration(b.Replay.state.config.Policy.state.version, b.Keys) != nil {
		return ErrInvalidPolicy
	}
	x, _ := c.ReplayKeyCustody()
	y, _ := next.ReplayKeyCustody()
	if x.Provider != y.Provider || x.Site != y.Site || x.APIProfile != y.APIProfile || x.ConfigurationVersion != y.ConfigurationVersion || !slices.Equal(x.Keys, y.Keys) {
		return ErrInvalidPolicy
	}
	a.SecretVerifier, b.SecretVerifier = CaptchaSecretVerifier{}, CaptchaSecretVerifier{}
	if !slices.Equal(captchaVerifierFields(a), captchaVerifierFields(b)) {
		return ErrInvalidPolicy
	}
	return nil
}

// ValidateSecretConfigurationSuccessor keeps credential rotation separate from
// ordinary managed configuration edits. Legacy unbound profiles are unchanged.
func (c CaptchaEvidenceCustody) ValidateSecretConfigurationSuccessor(next CaptchaEvidenceCustody) error {
	if c.state == nil || next.state == nil {
		return ErrInvalidPolicy
	}
	a, b := c.state.config.SecretVerifier.state, next.state.config.SecretVerifier.state
	if a == nil && b == nil {
		return nil
	}
	if a == nil || b == nil || a.credential.state.key != b.credential.state.key || a.credential.state.secretID != b.credential.state.secretID {
		return ErrInvalidPolicy
	}
	return nil
}

func (CaptchaSecretVerifierProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaSecretVerifierProfile(redacted)")
}
func (CaptchaSecretVerifierProfile) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (CaptchaSecretVerifierProfile) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (CaptchaProviderCredential) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaProviderCredential(redacted)")
}
func (CaptchaProviderCredential) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaProviderCredential) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaSecretVerifier) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaSecretVerifier(redacted)")
}
func (CaptchaSecretVerifier) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaSecretVerifier) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
