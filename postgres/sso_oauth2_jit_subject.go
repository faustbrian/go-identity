package postgres

import "context"

// SSOOAuth2SubjectAvailable reports absence of both live and retired accounts
// for the exact trusted native sso.oauth2.v1.<64 lowercase hex> subject tuple
// in this tenant. It is a bounded primary observation, not endpoint identity
// proof, provisioning permission or a lease on absence. Apply must recheck the
// tuple inside its original Work and the existing unique index fences writes.
//
// Install the protocol-neutral index from the existing
// SSOOIDCSubjectAvailabilityMigrationSource once before selecting JIT. Invalid
// scope returns InvalidInput; cancellation/deadlines retain repository semantics,
// storage failure returns Unavailable, and every error returns false.
func (r *Repository) SSOOAuth2SubjectAvailable(ctx context.Context, q ProviderSigninAccountQuery) (bool, error) {
	if !r.validAccountRead(ctx) || q.Validate() != nil || !validSSOOAuth2JITProviderNamespace(q.Provider) {
		return false, invalidAccountQuery()
	}
	return r.readSSOJITSubjectAvailable(ctx, q)
}
