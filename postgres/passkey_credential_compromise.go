package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

func invalidPasskeyCredentialCompromise() error {
	return identity.InvalidInputError{Field: "passkey_credential_compromise"}
}

var passkeyCompromiseProfile = passkeyReferenceProfile{
	prefix: "passkey-compromise-reference.",
	event:  "identity.passkey.mark_compromised",
	operations: []identity.FeatureOperation{
		{Owner: "passkey", OperationID: "identity.passkey.signin-verify", SchemaID: "identity.passkey.signin-verify.compromise-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	},
	invalid: invalidPasskeyCredentialCompromise,
}

// PasskeyCredentialCompromiseFields binds an existing passkey reference and
// all three independent user security epochs to the original signin command
// whose verified assertion proved a cloned authenticator. Version must be
// positive with a representable successor. The fields carry no protocol bytes
// or authentication permission. Construction performs no IO.
func PasskeyCredentialCompromiseFields(c identity.CredentialRef, a UserAuthorityAdmission) ([]identity.FeatureField, error) {
	return passkeyRetirementFields(passkeyCompromiseProfile, c, a)
}

// CompromisePasskeyCredential disables and advances only the exact passkey
// reference whose verified assertion the WebAuthn owner judged a clone. The
// original command must bind PasskeyCredentialCompromiseFields under the exact
// identity.passkey.signin-verify.compromise-v1 schema and the canonical
// identity.passkey.mark_compromised lifecycle at index zero. Like removal it
// fences primary locks and current expiry through the sole coordinator Work,
// keeps the reference reserved and leaves user-wide epochs unchanged; the
// native owner advances its passkey authority to invalidate passkey sessions.
// It must call CheckCompromisedPasskeyCredential before commit. Every live
// rejection poisons the Work; no transaction, callback or goroutine is kept.
func (w Work) CompromisePasskeyCredential(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, c identity.CredentialRef, a UserAuthorityAdmission) error {
	return w.retirePasskeyReference(ctx, passkeyCompromiseProfile, owner, command, c, a)
}

// CheckCompromisedPasskeyCredential checks the exact provisional disabled
// successor and unchanged user epochs in the same participant's final
// invocation. A disabled row without this Work's original compromise is not
// proof. It performs bounded primary reads only.
func (w Work) CheckCompromisedPasskeyCredential(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, c identity.CredentialRef, a UserAuthorityAdmission) error {
	return w.checkRetiredPasskeyReference(ctx, passkeyCompromiseProfile, owner, command, c, a)
}
