package postgres

import (
	"context"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// CheckAuditExportCSRF verifies the original session's synchronizer token using
// only its exact state-named key from this owner's frozen eligible keys. It is
// pure: call before quota or target lookup. It neither consumes token custody
// nor authenticates an observation, grants access, reserves a command or revokes
// a session. Missing or mismatched state/key/token returns ErrCSRFDenied.
func (e *CookieRevokeOneExecutor) CheckAuditExportCSRF(original session.Session, token session.CSRFToken) error {
	if e == nil || e.base == nil {
		return session.ErrInvalidInput
	}
	_, err := selectRevokeCSRFKey(original, token, e.keys)
	return err
}

// RequireAuditExportSession retains the original configured session authority
// only inside the exact Audit Export owner's live Work. It fences all selected
// native authentication dimensions, the complete original session and family,
// and then any selected organization, retaining their existing lock order. At
// primary time the unchanged authenticated observation and original freshness
// must still hold. No session, authority version, cutoff or evidence is renewed.
//
// The caller must source observed from its configured cookie reader, bind that
// same original observation into its immutable export intent, check access
// separately, and call this in Apply and final checks. It must abort Work on
// every error and retain all locks through commit. This helper proves neither
// cookie transport nor an access grant; it owns no transaction, command, quota,
// revocation or credential fallback. Borrowed dependencies must remain alive.
func (e *CookieRevokeOneExecutor) RequireAuditExportSession(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, observed session.GetResult, token session.CSRFToken) error {
	if ctx == nil || e == nil || e.base == nil || e.base.owned == nil || e.base.owned.native == nil {
		return session.ErrInvalidInput
	}
	if cause := identity.CallerCause(ctx); cause != nil {
		return readError(ctx, cause)
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || feature != kernel.AuditExportRegistration() || binding.ValidateFor(feature.Operation) != nil || life != (kernel.LifecyclePlan{}) {
		return identity.ForbiddenError{}
	}
	original := observed.Session
	spec, err := original.Bindings()
	if err != nil || !observed.Authenticated || binding.TenantID != spec.TenantID || binding.UserID != spec.UserID ||
		binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(spec.UserID) || binding.AnonymousFlowID != "" {
		return identity.ForbiddenError{}
	}
	key, err := selectRevokeCSRFKey(original, token, e.keys)
	if err != nil {
		return err
	}
	native := e.base.owned.native
	if err := native.requireRevokeRecordAuthorityFor(ctx, w, owner, original, binding); err != nil {
		return err
	}
	config := Config{Schema: strings.Trim(native.schema, "\""), MaximumDuration: native.maximumDuration}
	if err := RequireCSRF(ctx, w, config, original, token, key); err != nil {
		return err
	}
	if err := native.requireRevokeOrganization(ctx, w, owner, binding, original); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	// now may be database time; the acceptance window belongs to the clock of
	// the service that accepted observed, and the session is judged across.
	if observed.Validate() != nil {
		return identity.ForbiddenError{}
	}
	lifetime, err := original.LifetimeAcross(now)
	if err != nil || !lifetime.Fresh {
		return identity.ForbiddenError{}
	}
	return nil
}
