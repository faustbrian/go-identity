package identity

import (
	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
)

type oauthReauthenticationCommandState struct {
	input  OAuthCallbackInput
	bearer authentication.BearerCredential
	proof  capability.Proof
}

// OAuthReauthenticationOperation names the native authenticated RP callback
// that may produce a proof. It is not the signin callback or account linking
// operation and grants no proof or authority by itself.
func OAuthReauthenticationOperation() FeatureOperation {
	return FeatureOperation{
		Owner: "identity/oauth", OperationID: "identity.oauth.reauthenticate", SchemaID: "identity.oauth.reauthenticate.rp-v1",
		SchemaVersion: 1, SubjectRequirement: FeatureSubjectUser, RecordRequirement: FeatureRecordRequired,
	}
}

// NewFeatureOAuthReauthenticationCommand retains the exact submitted original
// callback input, original session bearer, and original state grant proof
// in joint opaque custody. It checks structure for the exact self-user native
// operation only. It does not authenticate any value, verify provider claims,
// consume state, or admit any action. Native execution must verify and bind the
// original session, code/state, grant, provider and authority before admitting
// exchange. No secret is added to fields, persisted, logged or transferred by
// this constructor. Input and proof retain the upstream shared custody lifetimes.
func NewFeatureOAuthReauthenticationCommand(spec FeatureCommandSpec, input OAuthCallbackInput, bearer authentication.BearerCredential, proof capability.Proof) (Command, error) {
	binding := spec.Binding
	if spec.Operation != OAuthReauthenticationOperation() || binding.ActorKind != authorization.SubjectUser || binding.ActorID != ActorID(binding.UserID) ||
		!input.live() || proof.ValidateBounds(32, 4096) != nil {
		return Command{}, invalidFeatureCommand()
	}
	frozen, err := freezeFeatureBearer(bearer, 32, 64)
	if err != nil {
		return Command{}, err
	}
	c, err := NewFeatureCommand(spec)
	if err != nil {
		return Command{}, err
	}
	c.feature.oauthReauthentication = func() oauthReauthenticationCommandState {
		return oauthReauthenticationCommandState{input: input, bearer: frozen, proof: proof}
	}
	return c, nil
}

// OAuthReauthenticationFeature returns the detached nonsecret metadata for the
// exact original callback. The legacy Feature accessor denies this variant.
func (c Command) OAuthReauthenticationFeature() (FeatureCommandSpec, bool) {
	if !c.isOAuthReauthentication() {
		return FeatureCommandSpec{}, false
	}
	return cloneFeatureSpec(c.feature.spec), true
}

// OAuthReauthenticationInput borrows the callback's exact code/state handle.
// Its original Destroy still invalidates all aliases; presence grants no
// authority to exchange or process the values outside native custody.
func (c Command) OAuthReauthenticationInput() (OAuthCallbackInput, bool) {
	if !c.isOAuthReauthentication() {
		return OAuthCallbackInput{}, false
	}
	return c.feature.oauthReauthentication().input, true
}

// OAuthReauthenticationCapabilityProof borrows the exact original grant proof.
// It returns no verified capability, active state or current authorization.
func (c Command) OAuthReauthenticationCapabilityProof() (capability.Proof, bool) {
	if !c.isOAuthReauthentication() {
		return capability.Proof{}, false
	}
	return c.feature.oauthReauthentication().proof, true
}

func (c Command) isOAuthReauthentication() bool {
	f := c.feature
	if f == nil || f.oauthReauthentication == nil || f.spec.Operation != OAuthReauthenticationOperation() {
		return false
	}
	return c.create == nil && c.update == nil && c.profile == nil && c.status == nil && c.unlink == nil && c.link == nil &&
		c.accountCounters == nil && c.linkPreparation == nil && c.unlinkPreparation == nil && c.identifier == nil && c.identifierProof == nil &&
		c.privacy == nil && c.privacyProof == nil && c.directoryUserImport == nil && c.globalAuthorityAdvance == nil && c.userAnonymize == nil &&
		f.code == nil && f.recovery == nil && f.preAuthCookie == nil && f.sessionToken == nil && f.passwordHash == nil && f.passwordChange == nil &&
		f.passwordReset == nil && f.passwordResetInput == nil && f.passwordSignin == nil && f.passwordSignup == nil &&
		f.passwordSignupInput == nil && f.phonePasswordReset == nil && f.otpPasswordReset == nil && f.passwordFirstSet == nil && f.samlIDPConfirmation == nil && f.requiredPasswordChange == nil
}
