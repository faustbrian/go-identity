package postgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFASecurityKeyCompletionSessionFields freezes the complete prospective
// password-primary/enrolled-security-key session. Original primary, factor,
// continuation, resolved remember policy and CSRF remain exhaustive. It carries
// no assertion, browser cookie, bearer or verification authority. The native
// owner must authenticate the public WebAuthn transition and commit every
// protocol/factor/child/session effect in the same Work.
func MFASecurityKeyCompletionSessionFields(record session.Session) ([]identity.FeatureField, error) {
	return mfaCompletionSessionFields(record, "security-key")
}

// MFASecurityKeyCompletionSession restores only the exhaustive projection of
// security-key-assert-verify v1 under its original anonymous-flow binding.
// Missing, mixed, extra or retargeted session fields deny. Successful structural
// reconstruction is not an assertion verifier or permission to issue a session;
// the native owner retains the original protocol and browser/child custody.
func MFASecurityKeyCompletionSession(command identity.Command) (session.Session, error) {
	return mfaCompletionSession(command, securityKeyCompletionSessionOperation(), "security-key")
}

func securityKeyCompletionSessionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-assert-verify", SchemaID: "mfa-security-key-assert-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}
