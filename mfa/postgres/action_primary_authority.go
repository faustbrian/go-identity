package mfapostgres

import (
	"context"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequireActionPrimaryFactors fences original known-empty MFA generations for
// selected native username rename, organization transfer/lifecycle and self-only
// passkey enrollment, credential-label update and self-deletion. Read the
// generations using ReadPasswordSigninFactors before freezing command intent;
// bind both action-primary.actor-factor-version and
// action-primary.target-factor-version as uint64 fields. Username rename is
// self-only and requires equal versions, as do archive and restore. Transfer
// requires distinct subjects.
// Missing, changed or enrolled state denies; no factor is initialized and no
// password-only fallback is inferred from session metadata.
//
// Freeze the bounded observations before original intent. In every protected
// preparation stage that exists, and at least in Apply and final precommit
// admission, acquire user/credential locks in canonical subject order before
// calling this guard. No separate preparation transaction is required.
// Factor locks follow canonical subject order and last until Work
// closes. Errors must abort Work. This guard creates no proof, transaction,
// callback, resource or goroutine and never refreshes retained authority.
func RequireActionPrimaryFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actorVersion, targetVersion uint64) error {
	if ctx == nil || owner == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	s, ok := command.Feature()
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !ok || b != s.Binding {
		return invalidAuthority()
	}
	subjects, err := actionPrimaryFactorSubjects(s, f, actorVersion, targetVersion)
	if err != nil {
		return err
	}
	for _, subject := range subjects {
		if _, err := readKnownEmptyFactors(ctx, w, b, subject.user, subject.version); err != nil {
			return err
		}
	}
	return identity.CallerCause(ctx)
}

type actionPrimaryFactorSubject struct {
	user    identity.UserID
	version uint64
}

func actionPrimaryFactorSubjects(s identity.FeatureCommandSpec, f kernel.FeatureRegistration, actorVersion, targetVersion uint64) ([]actionPrimaryFactorSubject, error) {
	b := s.Binding
	if actorVersion == 0 || targetVersion == 0 || b.ValidateFor(s.Operation) != nil || f.Operation != s.Operation || b.ActorKind != authorization.SubjectUser || b.ActorID == "" || b.UserID == "" {
		return nil, invalidAuthority()
	}
	op := identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.update", SchemaID: "identity.username.update.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := kernel.ContributorDescriptor{Owner: "identity/username/postgres", ContractID: "identity.username", Version: 1}
	transfer := s.Operation.OperationID == "identity.organization.owner-transfer"
	if transfer {
		op = identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.owner-transfer", SchemaID: "organization-membership", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
		descriptor = kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
		if string(b.ActorID) == string(b.UserID) {
			return nil, invalidAuthority()
		}
	} else {
		if s.Operation.OperationID == "identity.organization.archive" || s.Operation.OperationID == "identity.organization.restore" {
			op = identity.FeatureOperation{Owner: "organization", OperationID: s.Operation.OperationID, SchemaID: "organization-lifecycle", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			descriptor = kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
		}
		if s.Operation.OperationID == "identity.organization.delete" {
			op = identity.FeatureOperation{Owner: "organization", OperationID: s.Operation.OperationID, SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			descriptor = kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
		}
		if s.Operation.OperationID == "identity.passkey.register-options" || s.Operation.OperationID == "identity.passkey.register-verify" || s.Operation.OperationID == "identity.passkey.update" || s.Operation.OperationID == "identity.passkey.delete" {
			op = identity.FeatureOperation{Owner: "passkey", OperationID: s.Operation.OperationID, SchemaID: s.Operation.OperationID + ".native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			descriptor = kernel.ContributorDescriptor{Owner: "passkey/postgres", ContractID: "identity.passkey", Version: 1}
		}
		if string(b.ActorID) != string(b.UserID) || actorVersion != targetVersion {
			return nil, invalidAuthority()
		}
	}
	if s.Operation != op || f.Contributor != descriptor {
		return nil, invalidAuthority()
	}
	matchedActor, matchedTarget := false, false
	for _, field := range s.Fields {
		switch field.Name {
		case "action-primary.actor-factor-version":
			if matchedActor || field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != actorVersion {
				return nil, invalidAuthority()
			}
			matchedActor = true
		case "action-primary.target-factor-version":
			if matchedTarget || field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != targetVersion {
				return nil, invalidAuthority()
			}
			matchedTarget = true
		default:
			if strings.HasPrefix(field.Name, "action-primary.") {
				return nil, invalidAuthority()
			}
		}
	}
	if !matchedActor || !matchedTarget {
		return nil, invalidAuthority()
	}
	subjects := []actionPrimaryFactorSubject{{identity.UserID(b.ActorID), actorVersion}}
	if transfer {
		subjects = append(subjects, actionPrimaryFactorSubject{b.UserID, targetVersion})
		if subjects[0].user > subjects[1].user {
			subjects[0], subjects[1] = subjects[1], subjects[0]
		}
	}
	return subjects, nil
}

// RequireActionPrimaryTOTPFactors is RequireActionPrimaryFactors for a
// TOTP-enrolled acting owner of an organization archive, restore, delete or
// owner transfer, whose fresh proof is an action-bound TOTP step-up. In
// canonical subject order it fences the actor's confirmed session factor
// (factorID at the exact enrollment and generation, with actor.AuthorityVersion
// bound as action-primary.actor-factor-version) and, for a transfer, the
// target's exact factor generation (action-primary.target-factor-version)
// whether or not the target is enrolled. Archive, restore and delete bind
// equal versions for the actor alone. It locks rows until Work closes and
// must run, in canonical order, before the action proof's own factor fence;
// propagate every error to abort. It creates no proof and consumes nothing.
func RequireActionPrimaryTOTPFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, factorID string, actor TOTPSessionFactorState, targetVersion uint64) error {
	return requireActionPrimaryMFAFactors(ctx, w, owner, command, session.MFAAuthenticationSpec{Method: "totp", FactorID: factorID, EnrollmentVersion: actor.EnrollmentVersion, FactorAuthorityVersion: actor.AuthorityVersion}, targetVersion)
}

// RequireActionPrimarySessionFactors is RequireActionPrimaryTOTPFactors for
// an acting owner whose completed password/MFA session was completed by any
// TOTP, OTP or security-key factor, whatever factor kind its fresh action
// proof uses: it fences that session factor at its exact enrollment (or
// security-key row version) and generation, and the transfer target's
// generation, in the same canonical order. Recovery-code and other factors
// deny. It creates no proof and consumes nothing.
func RequireActionPrimarySessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, factor session.MFAAuthenticationSpec, targetVersion uint64) error {
	switch factor.Method {
	case "totp", "otp", "security-key":
		return requireActionPrimaryMFAFactors(ctx, w, owner, command, factor, targetVersion)
	default:
		return identity.ForbiddenError{}
	}
}

func requireActionPrimaryMFAFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, factor session.MFAAuthenticationSpec, targetVersion uint64) error {
	factorID := factor.FactorID
	actor := TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}
	if ctx == nil || owner == nil || actor.EnrollmentVersion == 0 || actor.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	s, ok := command.Feature()
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !ok || b != s.Binding {
		return invalidAuthority()
	}
	if _, organization := organizationActionOperation(s.Operation.OperationID); !organization {
		return invalidAuthority()
	}
	subjects, err := actionPrimaryFactorSubjects(s, f, actor.AuthorityVersion, targetVersion)
	if err != nil {
		return err
	}
	for _, subject := range subjects {
		if string(subject.user) == string(b.ActorID) {
			switch factor.Method {
			case "totp":
				err = requireTOTPSessionFactor(ctx, w, b, subject.user, factorID, actor)
			case "otp":
				err = requireOTPSessionFactor(ctx, w, b, subject.user, factorID, OTPSessionFactorState(actor))
			case "security-key":
				err = requireSecurityKeySessionFactor(ctx, w, b, subject.user, factorID, SecurityKeySessionFactorState(actor))
			default:
				err = identity.ForbiddenError{}
			}
		} else {
			_, err = readFactorAuthority(ctx, w, b, subject.user, subject.version)
		}
		if err != nil {
			return err
		}
	}
	return identity.CallerCause(ctx)
}

// RequireOwnerTransferFactors is RequireActionPrimaryFactors for a
// single-factor owner's ownership transfer to any member: in canonical subject
// order it requires the actor's known-empty factor generation (bound as
// action-primary.actor-factor-version) and fences the target's exact factor
// generation (action-primary.target-factor-version) whether or not the target
// is enrolled. A transfer moves no factor or credential of either subject.
// Locks last until Work closes; propagate every error to abort.
func RequireOwnerTransferFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, actorVersion, targetVersion uint64) error {
	if ctx == nil || owner == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	s, ok := command.Feature()
	b, f, _, err := w.FeatureScope(owner)
	if err != nil || !ok || b != s.Binding || s.Operation.OperationID != "identity.organization.owner-transfer" {
		return invalidAuthority()
	}
	subjects, err := actionPrimaryFactorSubjects(s, f, actorVersion, targetVersion)
	if err != nil {
		return err
	}
	for _, subject := range subjects {
		if string(subject.user) == string(b.ActorID) {
			_, err = readKnownEmptyFactors(ctx, w, b, subject.user, subject.version)
		} else {
			_, err = readFactorAuthority(ctx, w, b, subject.user, subject.version)
		}
		if err != nil {
			return err
		}
	}
	return identity.CallerCause(ctx)
}
