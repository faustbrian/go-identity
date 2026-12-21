package identity

import (
	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	primitive "github.com/faustbrian/go-password/v2"
)

//sumtype:decl
type otpPasswordResetCommandState interface {
	otpPasswordResetCommandState()
}

type otpPasswordResetInputState struct {
	password primitive.Secret
	proof    capability.Proof
	code     authproof.OneTimeCode
	cookie   auth.BearerCredential
}

type otpPasswordResetGeneratedState struct {
	hash   primitive.EncodedHash
	proof  capability.Proof
	code   authproof.OneTimeCode
	cookie auth.BearerCredential
}

func (otpPasswordResetInputState) otpPasswordResetCommandState()     {}
func (otpPasswordResetGeneratedState) otpPasswordResetCommandState() {}

// OTPPasswordResetOperation identifies only the selected sessionless email-code
// recovery profile. It is not capability-link reset, SMS/TOTP recovery, OTP
// signin or permission to replace a password. The native owner must authenticate
// the original email challenge, browser and current account/credential/factor
// scope, then consume the code with password and required session effects in the
// sole coordinator transaction. Returning this descriptor enables no workflow.
func OTPPasswordResetOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.password-reset", SchemaID: "identity.otp.password-reset.email-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordRequired}
}

// OTPPasswordResetRequestOperation selects the original OTP Send owner with
// email-code delivery and hidden selected capability custody. The operation
// remains identity.otp.send; ordinary sends keep their different schema. An
// actual request owner must authenticate the
// original sessionless browser and current verified recipient/factor authority,
// and stage code, hidden capability and delivery in the sole original Work.
// This descriptor performs no lookup, signing, mutation or enablement.
func OTPPasswordResetRequestOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity.otp.send.email-password-reset-v1", SchemaVersion: 1, RecordRequirement: FeatureRecordOmitted, SubjectRequirement: FeatureSubjectAnonymousFlow}
}

// NewFeatureOTPPasswordResetInputCommand freezes original password, native-hidden
// reset capability, submitted email OTP and original browser cookie together. Only the exact
// OTPPasswordResetOperation descriptor is admitted. Password bounds are 1..1MiB;
// cookie syntax is canonical unpadded base64url for 32..64 bytes; code validation
// is structural only. Proof transport is 32..4096 canonical bytes; only native
// composition may obtain it from genuine original encrypted issuance custody.
// It must never be accepted as a second public credential in this selected path.
// No password bytes are copied, normalized or hashed.
//
// All inputs remain borrowed opaque owners. Keep them alive during bounded use
// and destroy the password after use; copies share terminal destruction and
// upstream proof transfer. This
// grants no code verification, cookie possession, current recovery authority or
// transaction permission. Native composition must retain all inputs in keyed
// original intent and may not preconsume OTP or fall back to another recovery
// path. Construction is immutable, concurrent-readable and performs no IO,
// callbacks, clock reads, proof issuance or consumption. Errors are redacted.
func NewFeatureOTPPasswordResetInputCommand(spec FeatureCommandSpec, password primitive.Secret, proof capability.Proof, code authproof.OneTimeCode, cookie auth.BearerCredential) (Command, error) {
	if password.Len() == 0 || password.Len() > 1<<20 {
		return Command{}, invalidFeatureCommand()
	}
	c, frozen, err := newOTPPasswordResetCommandBase(spec, proof, code, cookie)
	if err != nil {
		return Command{}, err
	}
	state := otpPasswordResetInputState{password: password, proof: proof, code: code, cookie: frozen}
	c.feature.otpPasswordReset = func() otpPasswordResetCommandState { return state }
	return c, nil
}

// NewFeatureOTPPasswordResetCommand retains the generated typed verifier and
// the same original OTP/browser inputs. EncodedHash transport is 1..16384 visible
// ASCII bytes. Native preparation must screen HIBP before hashing and must
// preserve original custody when generating this disjoint execution variant.
// It neither screens nor hashes passwords and grants no authentication or
// mutation authority. Lifetime, redaction and atomicity obligations are those
// of NewFeatureOTPPasswordResetInputCommand; no bearer proof is manufactured.
func NewFeatureOTPPasswordResetCommand(spec FeatureCommandSpec, hash primitive.EncodedHash, proof capability.Proof, code authproof.OneTimeCode, cookie auth.BearerCredential) (Command, error) {
	if !validPasswordHashTransport(hash.String()) {
		return Command{}, invalidFeatureCommand()
	}
	c, frozen, err := newOTPPasswordResetCommandBase(spec, proof, code, cookie)
	if err != nil {
		return Command{}, err
	}
	state := otpPasswordResetGeneratedState{hash: hash, proof: proof, code: code, cookie: frozen}
	c.feature.otpPasswordReset = func() otpPasswordResetCommandState { return state }
	return c, nil
}

func newOTPPasswordResetCommandBase(spec FeatureCommandSpec, proof capability.Proof, code authproof.OneTimeCode, cookie auth.BearerCredential) (Command, auth.BearerCredential, error) {
	if spec.Operation != OTPPasswordResetOperation() || proof.ValidateBounds(32, 4096) != nil {
		return Command{}, auth.BearerCredential{}, invalidFeatureCommand()
	}
	if _, err := code.CommandDigest([32]byte{1}, "identity.command.validation"); err != nil {
		return Command{}, auth.BearerCredential{}, invalidFeatureCommand()
	}
	frozen, err := freezeFeaturePreAuthCookie(cookie)
	if err != nil {
		return Command{}, auth.BearerCredential{}, err
	}
	c, err := NewFeatureCommand(spec)
	if err != nil {
		return Command{}, auth.BearerCredential{}, err
	}
	return c, frozen, nil
}

func (c Command) otpPasswordResetState() (otpPasswordResetCommandState, bool) {
	f := c.feature
	if f == nil || f.otpPasswordReset == nil || f.spec.Operation != OTPPasswordResetOperation() {
		return nil, false
	}
	if c.create != nil || c.update != nil || c.profile != nil || c.status != nil || c.unlink != nil || c.link != nil ||
		c.accountCounters != nil || c.linkPreparation != nil || c.unlinkPreparation != nil || c.identifier != nil ||
		c.identifierProof != nil || c.privacy != nil || c.privacyProof != nil || c.directoryUserImport != nil ||
		c.globalAuthorityAdvance != nil || c.userAnonymize != nil || c.deletionRequest != nil || c.deletionConfirm != nil ||
		f.code != nil || f.recovery != nil || f.preAuthCookie != nil || f.sessionToken != nil || f.passwordHash != nil ||
		f.passwordChange != nil || f.passwordReset != nil || f.passwordResetInput != nil || f.passwordSignin != nil ||
		f.passwordSignup != nil || f.passwordSignupInput != nil || f.passwordFirstSet != nil ||
		f.phonePasswordReset != nil || f.samlIDPConfirmation != nil || f.oauthReauthentication != nil || f.requiredPasswordChange != nil {
		return nil, false
	}
	state := f.otpPasswordReset()
	return state, state != nil
}

func (c Command) otpPasswordResetInput() (otpPasswordResetInputState, bool) {
	state, valid := c.otpPasswordResetState()
	if !valid {
		return otpPasswordResetInputState{}, false
	}
	input, ok := state.(otpPasswordResetInputState)
	return input, ok
}

func (c Command) otpPasswordResetGenerated() (otpPasswordResetGeneratedState, bool) {
	state, valid := c.otpPasswordResetState()
	if !valid {
		return otpPasswordResetGeneratedState{}, false
	}
	generated, ok := state.(otpPasswordResetGeneratedState)
	return generated, ok
}

// OTPPasswordResetInputFeature returns an independently owned secret-free
// projection only for original email-code reset preparation. Generated, legacy,
// mixed and zero variants deny. Metadata survives password destruction but grants
// no permission to generate a verifier, compare a code or recover an outcome.
func (c Command) OTPPasswordResetInputFeature() (FeatureCommandSpec, bool) {
	if _, ok := c.otpPasswordResetInput(); !ok {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// OTPPasswordResetInputCustody borrows original password, hidden proof, code and browser cookie
// together, in that order. Presence is structural, not proof. Zero/mixed/other
// variants deny. Do not log, serialize or persist this tuple; preserve all owner
// lifetimes during bounded use and retain only code-free recovery metadata.
func (c Command) OTPPasswordResetInputCustody() (primitive.Secret, capability.Proof, authproof.OneTimeCode, auth.BearerCredential, bool) {
	s, ok := c.otpPasswordResetInput()
	return s.password, s.proof, s.code, s.cookie, ok
}

// OTPPasswordResetFeature returns independently owned metadata only for the
// generated joint email-code reset command. Input, mixed, legacy and zero
// variants deny. It grants no verification or execution authority.
func (c Command) OTPPasswordResetFeature() (FeatureCommandSpec, bool) {
	if _, ok := c.otpPasswordResetGenerated(); !ok {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// OTPPasswordResetCustody borrows generated typed verifier, original hidden proof, code and
// browser cookie together. It authenticates nothing and grants no transaction
// authority. Verifier persistence belongs only to the native password owner.
// Discard secret-bearing copies after bounded use; Go cannot erase immutable
// verifier/code/cookie strings completely. Zero/mixed/other variants deny.
func (c Command) OTPPasswordResetCustody() (primitive.EncodedHash, capability.Proof, authproof.OneTimeCode, auth.BearerCredential, bool) {
	s, ok := c.otpPasswordResetGenerated()
	return s.hash, s.proof, s.code, s.cookie, ok
}
