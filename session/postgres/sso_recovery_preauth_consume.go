package postgres

import (
	"context"
	"crypto/subtle"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// ConsumeSSORecoveryPreAuth consumes only the exact original recovery browser
// flow in the caller's existing primary transaction. It checks the named
// recipient, organization, enforcement revision, capability, origin and actual
// cookie HMAC/key version before any write. Both existing reserve and finalize
// transitions retain their original locked-primary expiry checks and custody.
// It neither authenticates the recipient nor consumes the break-glass grant.
//
// The trusted native owner must derive use from its sealed consuming Work,
// independently fence capability and recovery-session effects, and abort or
// poison the entire transaction on every error, including a late finalization
// failure. Never pass request-supplied use or an independent connection. This
// helper cannot prove transaction ownership or current permission. It does not
// begin/close a transaction, reveal a cookie, mint authority or renew a time.
// Replays deny; ambiguous outcomes use the original coordinator command rather
// than another call, rebind, replacement flow or release inferred from timeout.
func ConsumeSSORecoveryPreAuth[R SessionRows](ctx context.Context, q PreAuthWriter[R], c Config, original session.PreAuthTransaction, use PreAuthUse, expected session.SSORecoveryPreAuthScope, origin string, cookie session.Token, key session.DigestKey) error {
	bounded, stop, spec, _, err := preAuthProfileContext(ctx, q, c, original, session.PreAuthProviderBinding{}, true)
	if err != nil {
		return err
	}
	defer stop()
	bound, err := original.SSORecoveryBindings()
	if err != nil || expected.Validate() != nil || bound.Scope != expected || origin != spec.Binding.Intent.Origin ||
		!validSSORecoveryPreAuthUse(use, spec, expected) {
		return identity.ForbiddenError{}
	}
	digest, err := cookie.SSORecoveryPreAuthDigest(key, spec.Binding, expected)
	if err != nil {
		return identity.ForbiddenError{}
	}
	sameKey := subtle.ConstantTimeEq(int32(digest.KeyVersion), int32(spec.Cookie.KeyVersion)) // #nosec G115 -- both sides convert the same way, so equality is preserved for comparison.
	sameDigest := subtle.ConstantTimeCompare(digest.Sum[:], spec.Cookie.Sum[:])
	if sameKey&sameDigest != 1 {
		return identity.ForbiddenError{}
	}
	selection := preAuthTransitionSelection{ssoRecovery: expected}
	if err := transitionSelectedPreAuth(bounded, q, c, original, use, selection); err != nil {
		return err
	}
	selection.final = true
	return transitionSelectedPreAuth(bounded, q, c, original, use, selection)
}

func validSSORecoveryPreAuthUse(use PreAuthUse, record session.PreAuthTransactionSpec, scope session.SSORecoveryPreAuthScope) bool {
	op := identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.break-glass.consume", SchemaID: "identity.sso.break-glass.consume.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged,
	}
	b, i := use.Command, record.Binding.Intent
	if scope.Validate() != nil || i.Purpose != session.PreAuthSSORecovery || i.Action != session.SSORecoveryPreAuthAction || b.ValidateFor(op) != nil ||
		use.Fingerprint == ([32]byte{}) || use.Generation == 0 {
		return false
	}
	// The service's original authorization policy is independent of the scoped
	// enforcement revision. Neither the recipient nor the browser is the actor.
	samePolicy := b.PolicyID == i.PolicyID && b.PolicyVersion == i.PolicyVersion
	sameScope := b.TenantID == i.TenantID && b.UserID == scope.RecipientID && b.RecordID == scope.OrganizationID
	dedicatedService := b.ActorKind == authorization.SubjectServiceAccount && string(b.ActorID) != string(b.UserID) && b.CorrelationID == string(b.CommandID)
	distinctCommand := string(b.CommandID) != string(record.Binding.ID) && string(b.CommandID) != scope.CapabilityID
	return samePolicy && sameScope && dedicatedService && distinctCommand
}
