package mfapostgres

import (
	"context"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireSSOEnforcementRecoveryTOTP fences the self-proving human actor's
// original confirmed TOTP enrollment and account-wide factor generation for
// exact native SSO enforcement-update Work. The command must be the original
// opaque command, with matching organization, user, factor and expected versions.
// The SSO owner must independently fence the real original password-plus-TOTP
// session, current primary, policy and organization in the same Work. Propagate
// every error to abort. Locks remain with the sole coordinator until commit or
// rollback; this guard authenticates nobody, checks no session expiry, grants
// no permission and issues no recovery credential or renewed proof.
func RequireSSOEnforcementRecoveryTOTP(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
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
	if err != nil || ssoEnforcementRecoveryTOTPScope(spec, binding, feature, life, actor, factorID, expected) != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, binding, actor, factorID, expected)
}

func ssoEnforcementRecoveryTOTPScope(command identity.FeatureCommandSpec, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, actor identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	operation := identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.enforcement.update",
		SchemaID: "identity.sso.enforcement.update.native-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential,
	}
	if command.Binding != binding || command.Operation != operation || feature.Operation != operation || binding.ValidateFor(operation) != nil {
		return invalidAuthority()
	}
	// Native sso.EnforcementPolicy uses the printable ASCII provider metadata
	// ID profile, narrower than the shared command's UTF-8 directory IDs.
	for _, b := range []byte(binding.RecordID) {
		if b < '!' || b > '~' {
			return invalidAuthority()
		}
	}
	if feature.Contributor != (kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.enforcement", Version: 1}) {
		return invalidAuthority()
	}
	if actor == "" || binding.UserID != actor || binding.ActorKind != authorization.SubjectUser || identity.UserID(binding.ActorID) != actor {
		return invalidAuthority()
	}
	if expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 || life.BeforeVersion == 0 || operation.ValidateRecordVersions(life.BeforeVersion, life.AfterVersion) != nil {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}

	var organization, user, factor, enrollmentVersion, authorityVersion bool
	for _, field := range command.Fields {
		switch field.Name {
		case "sso.enforcement.recovery.organization":
			if organization || field.Value.Kind != identity.FeatureText || field.Value.Text != binding.RecordID {
				return invalidAuthority()
			}
			organization = true
		case "sso.enforcement.recovery.user":
			if user || field.Value.Kind != identity.FeatureText || field.Value.Text != string(actor) {
				return invalidAuthority()
			}
			user = true
		case "sso.enforcement.recovery.factor":
			if factor || field.Value.Kind != identity.FeatureText || field.Value.Text != factorID {
				return invalidAuthority()
			}
			factor = true
		case "sso.enforcement.recovery.enrollment-version":
			if enrollmentVersion || field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != expected.EnrollmentVersion {
				return invalidAuthority()
			}
			enrollmentVersion = true
		case "sso.enforcement.recovery.factor-authority-version":
			if authorityVersion || field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != expected.AuthorityVersion {
				return invalidAuthority()
			}
			authorityVersion = true
		default:
			if field.Name == "sso.enforcement.recovery" || strings.HasPrefix(field.Name, "sso.enforcement.recovery.") {
				return invalidAuthority()
			}
		}
	}
	if !organization || !user || !factor || !enrollmentVersion || !authorityVersion {
		return invalidAuthority()
	}
	return nil
}
