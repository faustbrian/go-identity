package identity

import (
	"strings"

	"github.com/faustbrian/go-authorization/v3"
)

// AdminPasswordSetOperation is the explicit administrative existing-password
// transition. Forced-change enforcement and preservation profiles are not
// implied by this structural operation; native selection remains mandatory.
func AdminPasswordSetOperation() FeatureOperation {
	return FeatureOperation{Owner: "identity/password", OperationID: "identity.admin.user-password-set", SchemaID: "admin-password-set", SchemaVersion: 1, SubjectRequirement: FeatureSubjectUser, RecordRequirement: FeatureRecordRequired}
}

// NewFeatureAdminPasswordSetCommand retains a prepared verifier separately from
// exact administrator/target metadata. This is bounded structural custody, not
// authentication, authorization, HIBP, proof freshness or execution permission.
// Only the native owner may admit current admin password/TOTP/CSRF authority,
// replace the target credential and revoke its sessions in the original Work.
// Encoded hashes are 1..16384 visible ASCII bytes, unchanged; never pass a raw
// password. Legacy self-change/reset accessors reject this distinct operation.
// No IO or callbacks run. Copies are immutable; discard verifier copies after
// bounded use. Immutable Go strings cannot guarantee complete secret erasure.
func NewFeatureAdminPasswordSetCommand(spec FeatureCommandSpec, encodedHash string) (Command, error) {
	if spec.Operation != AdminPasswordSetOperation() || spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.UserID == "" || !validPasswordHashTransport(encodedHash) {
		return Command{}, invalidFeatureCommand()
	}
	c, err := NewFeatureCommand(spec)
	if err != nil {
		return Command{}, err
	}
	hash := strings.Clone(encodedHash)
	c.feature.passwordHash = func() string { return hash }
	return c, nil
}

func (c Command) validAdminPasswordSet() bool {
	return c.validFeatureVariant() && c.feature.spec.Operation == AdminPasswordSetOperation() && c.feature.passwordHash != nil && c.feature.code == nil && c.feature.recovery == nil && c.feature.preAuthCookie == nil && c.feature.sessionToken == nil && c.feature.passwordChange == nil && c.feature.passwordReset == nil && c.feature.passwordResetInput == nil && c.feature.passwordSignin == nil && c.feature.passwordSignup == nil && c.feature.passwordSignupInput == nil
}

// AdminPasswordSetFeature returns independently owned hash-free metadata only
// for the exact administrative custody variant. It grants no execution authority.
func (c Command) AdminPasswordSetFeature() (FeatureCommandSpec, bool) {
	if !c.validAdminPasswordSet() {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// AdminPasswordSetHash borrows the original prepared verifier for the native
// keyed intent and material writer. Never log, serialize or disclose this value.
func (c Command) AdminPasswordSetHash() (string, bool) {
	if !c.validAdminPasswordSet() {
		return "", false
	}
	return c.feature.passwordHash(), true
}
