package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireSSOBreakGlassIssueActorTOTP fences the issuing human's original
// confirmed TOTP enrollment and factor generation during exact native
// break-glass issue Apply and final Commit checks. The named recipient may
// differ from the issuer; the recipient's factor cannot satisfy this guard.
// The original opaque command and audit-only, lifecycle-free registration
// remain kernel-owned; no factor fields are added to its issuance intent.
// The SSO owner must retain the original authenticated MFA session authority,
// not caller-supplied factor metadata, and independently fence current primary,
// session freshness, CSRF, permission, organization and enforcement policy in
// the same Work. Propagate every error to abort. The coordinator owns the locks
// until commit or rollback. This guard authenticates nobody, grants no
// permission and neither issues nor reveals a break-glass credential.
func RequireSSOBreakGlassIssueActorTOTP(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	spec, ok := command.Feature()
	if !ok {
		return invalidAuthority()
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || ssoBreakGlassIssueActorTOTPScope(spec, binding, feature, life, actor, factorID, expected) != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func ssoBreakGlassIssueActorTOTPScope(command identity.FeatureCommandSpec, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	operation := kernel.SSOBreakGlassIssueOperation()
	if command.Binding != binding || command.Operation != operation || feature.Operation != operation || binding.ValidateFor(operation) != nil {
		return invalidAuthority()
	}
	if feature.Contributor != kernel.SSOBreakGlassIssueDescriptor() || life != (kernel.LifecyclePlan{}) {
		return invalidAuthority()
	}
	if actor == "" || binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != actor {
		return invalidAuthority()
	}
	// Native sso.EnforcementPolicy uses the printable ASCII provider metadata
	// ID profile, narrower than the shared command's UTF-8 directory IDs.
	for _, b := range []byte(binding.RecordID) {
		if b < '!' || b > '~' {
			return invalidAuthority()
		}
	}
	if expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return nil
}
