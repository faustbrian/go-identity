package risk

import (
	"fmt"
	"io"
	"slices"
	"strconv"
)

// CaptchaVerifierIdentity is restricted native retention metadata, not public
// provider evidence or permission. Commitment uses the existing evidence-key
// owner and complete immutable verifier fields. Never include it in responses,
// logs or metrics. Its version identifies the retained evidence key only.
type CaptchaVerifierIdentity struct {
	Version    uint32
	Commitment [32]byte
}

// CaptchaVerifierCustody is an opaque independently owned native projection.
// Neither command/flow nor the caller's configuration-version label enters its
// identity, so relabeling cannot impersonate an actual verifier change. This
// finite profile does not rotate keys, policy or replay scope.
type CaptchaVerifierCustody struct{ state *captchaVerifierCustodyState }
type captchaVerifierCustodyState struct{ identities []CaptchaVerifierIdentity }

// VerifierCustody derives exact keyed verifier identities without IO, time,
// randomness or callbacks. It does not disclose raw configuration or keys.
func (c CaptchaEvidenceCustody) VerifierCustody() (CaptchaVerifierCustody, error) {
	if c.state == nil {
		return CaptchaVerifierCustody{}, ErrInvalidPolicy
	}
	config := c.state.config
	replay := config.Replay.state.config
	fields := append([]string{replay.Provider, replay.Site, replay.APIProfile}, captchaVerifierFields(config)...)
	// These bounded admission/runtime settings do not belong to the historical
	// signed command profile, but are part of exact native startup selection.
	fields = append(fields, strconv.FormatInt(int64(config.Timeout), 10), strconv.Itoa(replay.MaxTokenBytes))
	identities := make([]CaptchaVerifierIdentity, len(config.Keys))
	for i, key := range config.Keys {
		identities[i] = CaptchaVerifierIdentity{Version: key.version, Commitment: evidenceMAC(key.digest, "identity-captcha-native-verifier-v1", fields)}
	}
	return CaptchaVerifierCustody{state: &captchaVerifierCustodyState{identities: identities}}, nil
}

// NativeIdentities explicitly transfers copies only to the same-primary native
// site adapter. It grants no registration, mutation, replay or disclosure right.
func (c CaptchaVerifierCustody) NativeIdentities() []CaptchaVerifierIdentity {
	if c.state == nil {
		return nil
	}
	return slices.Clone(c.state.identities)
}

// SameVerifier compares complete retained key identities, order independently.
// Zero never matches, including another zero.
func (c CaptchaVerifierCustody) SameVerifier(other CaptchaVerifierCustody) bool {
	if c.state == nil || other.state == nil || len(c.state.identities) != len(other.state.identities) {
		return false
	}
	for _, key := range c.state.identities {
		if !slices.Contains(other.state.identities, key) {
			return false
		}
	}
	return true
}

// ValidateVerifierCustody authenticates this exact immutable verifier projection.
func (c CaptchaEvidenceCustody) ValidateVerifierCustody(binding CaptchaVerifierCustody) error {
	want, err := c.VerifierCustody()
	if err != nil || !want.SameVerifier(binding) {
		return ErrInvalidPolicy
	}
	return nil
}

// ValidateVerifierIntent authenticates an opaque intent's actual immutable
// issuer custody before a native executor permits provider IO. Equal replay
// labels alone do not prove equal verifier configuration. This compares the
// existing owner-derived keyed binding and retained key custody, without IO,
// token access or another digest authority. It grants no current site/use
// authority; native primary admission and final restoration remain required.
func (c CaptchaEvidenceCustody) ValidateVerifierIntent(intent CaptchaEvidenceIntent) error {
	if c.state == nil || intent.state == nil || intent.state.owner == nil {
		return ErrInvalidEvidenceExecution
	}
	return c.ValidateIssuerCustody(CaptchaEvidenceCustody{state: intent.state.owner})
}

// ValidateIssuerCustody authenticates the complete immutable issuer selection,
// including evidence signing keys and replay-key identities. A matching verifier
// projection alone cannot authorize different replay custody under the same
// labels. This local comparison performs no IO and grants no current site or
// protected-use authority; the primary admission and restoration fences remain.
func (c CaptchaEvidenceCustody) ValidateIssuerCustody(incoming CaptchaEvidenceCustody) error {
	if c.state == nil || incoming.state == nil {
		return ErrInvalidEvidenceExecution
	}
	config := incoming.state.config
	if c.ValidateConfiguration(config.Replay.state.config.Policy.state.version, config.Keys) != nil {
		return ErrInvalidEvidenceExecution
	}
	binding, err := incoming.VerifierCustody()
	if err != nil || c.ValidateVerifierCustody(binding) != nil {
		return ErrInvalidEvidenceExecution
	}
	want, _ := c.ReplayKeyCustody()
	got, err := incoming.ReplayKeyCustody()
	if err != nil || want.Provider != got.Provider || want.Site != got.Site || want.APIProfile != got.APIProfile || want.ConfigurationVersion != got.ConfigurationVersion || !slices.Equal(want.Keys, got.Keys) {
		return ErrInvalidEvidenceExecution
	}
	return nil
}

func (CaptchaVerifierCustody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaVerifierCustody(redacted)")
}
func (CaptchaVerifierCustody) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaVerifierCustody) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaVerifierIdentity) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.CaptchaVerifierIdentity(redacted)")
}
func (CaptchaVerifierIdentity) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (CaptchaVerifierIdentity) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
