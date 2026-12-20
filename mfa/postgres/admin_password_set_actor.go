package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireAdminPasswordSetActorTOTP fences only the genuine administrator's
// original completed TOTP factor for the dedicated native password-set owner.
// It neither authenticates a session nor grants administrative permission.
// The caller must first fence current actor credential/authorization and retain
// exact original session/CSRF custody in this same Work. No factor is consumed,
// refreshed, reset or replaced; this is not an MFA recovery operation.
func RequireAdminPasswordSetActorTOTP(ctx context.Context, w kernel.Work, owner kernel.AdminPasswordSetContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || owner == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	b, registration, life, err := w.FeatureScope(owner)
	spec, ok := command.AdminPasswordSetFeature()
	if err != nil || !ok || spec.Binding != b || spec.Operation != identity.AdminPasswordSetOperation() || registration.Operation != spec.Operation ||
		registration.Contributor != (kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) ||
		b.ActorKind != authorization.SubjectUser || identity.UserID(b.ActorID) != actor || b.UserID == actor ||
		life.EventType != "password.changed.v1" || life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) || life.AfterVersion != life.BeforeVersion+1 {
		return invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	return requireTOTPSessionFactor(ctx, w, b, actor, factorID, expected)
}
