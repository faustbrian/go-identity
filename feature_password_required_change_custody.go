package identity

import (
	"strings"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-capability/v2"
	primitive "github.com/faustbrian/go-password/v2"
)

type requiredPasswordChangeCommandState struct {
	input    bool
	password primitive.Secret
	hash     string
	proof    capability.Proof
	cookie   auth.BearerCredential
}

// NewFeatureRequiredPasswordChangeInputCommand freezes original new-password,
// change-only capability and original preauth cookie custody before a verifier
// exists. Only RequiredPasswordChangeOperation is admitted. Password bounds are
// 1..1MiB; proof bounds are 32..16KiB and cookie transport is the existing
// canonical 32..64-byte base64url profile. This is structural custody, not
// successful password comparison, signed-purpose authentication or permission
// to consume. The native owner must use existing reserve-before-hash preparation.
// Copies share Secret/Proof terminal owners; caller must destroy the password
// after bounded execution. No secret is normalized, verified or copied here.
func NewFeatureRequiredPasswordChangeInputCommand(spec FeatureCommandSpec, password primitive.Secret, proof capability.Proof, cookie auth.BearerCredential) (Command, error) {
	if password.Len() == 0 || password.Len() > 1<<20 {
		return Command{}, invalidFeatureCommand()
	}
	return newFeatureRequiredPasswordChangeCommand(spec, requiredPasswordChangeCommandState{input: true, password: password, proof: proof, cookie: cookie})
}

// NewFeatureRequiredPasswordChangeCommand freezes generated verifier custody
// with the unchanged original capability and browser. It is not authenticated
// self-change or reset. Native parsing/policy/current authority and atomic
// exact-generation clearing remain mandatory. Hash bytes are preserved, bounded
// visible ASCII, never a raw password. Immutable Go strings cannot promise
// erasure; discard borrowed copies after bounded use. No IO or callbacks run.
func NewFeatureRequiredPasswordChangeCommand(spec FeatureCommandSpec, encodedHash string, proof capability.Proof, cookie auth.BearerCredential) (Command, error) {
	if !validPasswordHashTransport(encodedHash) {
		return Command{}, invalidFeatureCommand()
	}
	return newFeatureRequiredPasswordChangeCommand(spec, requiredPasswordChangeCommandState{hash: strings.Clone(encodedHash), proof: proof, cookie: cookie})
}

func newFeatureRequiredPasswordChangeCommand(spec FeatureCommandSpec, state requiredPasswordChangeCommandState) (Command, error) {
	if spec.Operation != RequiredPasswordChangeOperation() || state.proof.ValidateBounds(32, 16384) != nil {
		return Command{}, invalidFeatureCommand()
	}
	cookie, err := freezeFeaturePreAuthCookie(state.cookie)
	if err != nil {
		return Command{}, err
	}
	c, err := NewFeatureCommand(spec)
	if err != nil {
		return Command{}, err
	}
	state.cookie = cookie
	c.feature.requiredPasswordChange = func() requiredPasswordChangeCommandState { return state }
	return c, nil
}

func (c Command) requiredPasswordChangeState(input bool) (requiredPasswordChangeCommandState, bool) {
	f := c.feature
	if f == nil || f.requiredPasswordChange == nil || f.spec.Operation != RequiredPasswordChangeOperation() || c.accountCounters != nil || c.identifierProof != nil || c.privacyProof != nil || c.globalAuthorityAdvance != nil || c.userAnonymize != nil || c.deletionRequest != nil || c.deletionConfirm != nil {
		return requiredPasswordChangeCommandState{}, false
	}
	// Clearing only this closure in a local observation lets the existing plain
	// feature grammar reject every other dedicated custody/kernel alternative.
	plain, shadow := c, *f
	shadow.requiredPasswordChange = nil
	plain.feature = &shadow
	if _, valid := plain.Feature(); !valid || f.code != nil || f.recovery != nil || f.preAuthCookie != nil || f.sessionToken != nil {
		return requiredPasswordChangeCommandState{}, false
	}
	state := f.requiredPasswordChange()
	if state.input != input || state.input && state.hash != "" || !state.input && !validPasswordHashTransport(state.hash) {
		return requiredPasswordChangeCommandState{}, false
	}
	return state, true
}

// RequiredPasswordChangeInputFeature returns owned safe metadata only for the
// original three-input preparation variant. Presence is not live custody.
func (c Command) RequiredPasswordChangeInputFeature() (FeatureCommandSpec, bool) {
	if _, ok := c.requiredPasswordChangeState(true); !ok {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// RequiredPasswordChangeInputCustody borrows all original inputs together.
// Never serialize, log or persist these values. No authentication is implied.
func (c Command) RequiredPasswordChangeInputCustody() (primitive.Secret, capability.Proof, auth.BearerCredential, bool) {
	s, ok := c.requiredPasswordChangeState(true)
	if !ok {
		return primitive.Secret{}, capability.Proof{}, auth.BearerCredential{}, false
	}
	return s.password, s.proof, s.cookie, true
}

// RequiredPasswordChangeFeature returns owned metadata for generated verifier
// custody only. Legacy hash/reset/session/MFA accessors reject this variant.
func (c Command) RequiredPasswordChangeFeature() (FeatureCommandSpec, bool) {
	if _, ok := c.requiredPasswordChangeState(false); !ok {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// RequiredPasswordChangeCustody borrows the exact verifier, change-only proof
// and original browser together. Borrowing grants no authority or freshness.
func (c Command) RequiredPasswordChangeCustody() (string, capability.Proof, auth.BearerCredential, bool) {
	s, ok := c.requiredPasswordChangeState(false)
	if !ok {
		return "", capability.Proof{}, auth.BearerCredential{}, false
	}
	return s.hash, s.proof, s.cookie, true
}
