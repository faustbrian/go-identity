package identity

import (
	auth "github.com/faustbrian/go-authentication/v2"
	authproof "github.com/faustbrian/go-authentication/v3"
	primitive "github.com/faustbrian/go-password/v2"
)

type passwordFirstSetCommandState struct {
	hash   primitive.EncodedHash
	code   authproof.OneTimeCode
	bearer auth.BearerCredential
	oauth  *oauthFirstPasswordCommandState
}

// NewFeaturePasswordFirstSetCommand freezes a prepared initial verifier, the
// submitted OTP and original source-session bearer in joint opaque custody.
// Only identity/password's identity.password.set, password-set v1, user-targeted,
// record-required descriptor is admitted. A nonzero upstream EncodedHash with
// 1..16384 visible ASCII transport bytes is required; bearer syntax is canonical
// unpadded base64url for 32..64 bytes. OTP validation uses upstream structural
// bounds only. Original encodings and code custody are preserved without renewal.
//
// This does not authenticate the bearer, verify or consume the OTP, screen a
// password, establish hash policy, prove absence of an existing password or
// authorize mutation. The native owner must bind every retained value into its
// keyed intent and atomically admit current self-user/session/factor authority,
// consume the original OTP and create the initial verifier. No change/signup
// proof or credential owner is borrowed. All legacy accessors reject this variant.
//
// Construction performs no IO, callbacks, clock reads or goroutines. Invalid
// input returns zero Command and a redacted error. Copies are immutable and safe
// for concurrent reads; discard all secret-bearing copies after bounded use.
// Go cannot guarantee complete erasure of immutable verifier, code or bearer
// storage. Recovery must retain secret-free metadata, never this custody.
func NewFeaturePasswordFirstSetCommand(spec FeatureCommandSpec, hash primitive.EncodedHash, code authproof.OneTimeCode, bearer auth.BearerCredential) (Command, error) {
	if !passwordFirstSetOperation(spec.Operation) || !validPasswordHashTransport(hash.String()) {
		return Command{}, invalidFeatureCommand()
	}
	if _, err := code.CommandDigest([32]byte{1}, "identity.command.validation"); err != nil {
		return Command{}, invalidFeatureCommand()
	}
	frozenBearer, err := freezeFeatureBearer(bearer, 32, 64)
	if err != nil {
		return Command{}, err
	}
	c, err := NewFeatureCommand(spec)
	if err != nil {
		return Command{}, err
	}
	state := passwordFirstSetCommandState{hash: hash, code: code, bearer: frozenBearer}
	// Like the other joint custody variants, a closure prevents unsupported fmt
	// reflection through private wrappers from traversing raw credential storage.
	c.feature.passwordFirstSet = func() passwordFirstSetCommandState { return state }
	return c, nil
}

func passwordFirstSetOperation(op FeatureOperation) bool {
	return op == passwordFirstSetOperationDescriptor()
}

func (c Command) passwordFirstSetState() (passwordFirstSetCommandState, bool) {
	s, ok := c.passwordFirstSetStateFor(passwordFirstSetOperationDescriptor())
	if !ok || s.oauth != nil {
		return passwordFirstSetCommandState{}, false
	}
	return s, true
}

func passwordFirstSetOperationDescriptor() FeatureOperation {
	return FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, SubjectRequirement: FeatureSubjectUser, RecordRequirement: FeatureRecordRequired}
}

func (c Command) passwordFirstSetStateFor(operation FeatureOperation) (passwordFirstSetCommandState, bool) {
	f := c.feature
	if f == nil || f.passwordFirstSet == nil || f.spec.Operation != operation {
		return passwordFirstSetCommandState{}, false
	}
	if c.create != nil || c.update != nil || c.profile != nil || c.status != nil || c.unlink != nil || c.link != nil ||
		c.accountCounters != nil || c.linkPreparation != nil || c.unlinkPreparation != nil || c.identifier != nil ||
		c.identifierProof != nil || c.privacy != nil || c.privacyProof != nil || c.directoryUserImport != nil ||
		c.globalAuthorityAdvance != nil || c.userAnonymize != nil || f.code != nil || f.recovery != nil ||
		f.preAuthCookie != nil || f.sessionToken != nil || f.passwordHash != nil || f.passwordChange != nil ||
		f.passwordReset != nil || f.passwordResetInput != nil || f.passwordSignin != nil || f.passwordSignup != nil ||
		f.passwordSignupInput != nil || f.phonePasswordReset != nil || f.otpPasswordReset != nil || f.samlIDPConfirmation != nil || f.oauthReauthentication != nil || f.requiredPasswordChange != nil {
		return passwordFirstSetCommandState{}, false
	}
	return f.passwordFirstSet(), true
}

// PasswordFirstSetFeature returns independently owned verifier/code/bearer-free
// metadata only for the dedicated initial-password command. Zero, mixed and
// every other variant deny. Projection mutation cannot change retained intent.
// Native execution must also select and exhaustively bind PasswordFirstSetCustody;
// this accessor grants no authentication, transaction or recovery authority.
func (c Command) PasswordFirstSetFeature() (FeatureCommandSpec, bool) {
	if _, ok := c.passwordFirstSetState(); !ok {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// PasswordFirstSetCustody borrows the original typed verifier, submitted OTP and
// source-session bearer together, in that order. Zero, mixed and other variants
// return zero values and false. Borrowing grants no successful verification,
// provenance, freshness, consumption or transaction authority. Never serialize,
// log or persist these values in command journals, recovery records or public
// responses; verifier persistence belongs only to the native password adapter.
// Concurrent immutable reads are safe; discard borrowed copies after bounded use.
func (c Command) PasswordFirstSetCustody() (primitive.EncodedHash, authproof.OneTimeCode, auth.BearerCredential, bool) {
	s, ok := c.passwordFirstSetState()
	return s.hash, s.code, s.bearer, ok
}
