package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type accountSetMemberFence struct {
	record       session.Session
	synchronizer session.CSRFToken
	csrfKey      session.CSRFKey
	credential   kernel.CredentialAdmission
	policy       kernel.UserAuthorizationAdmission
	actor        bool
}

type accountSetFences struct {
	directory kernel.DirectoryAuthorityAdmission
	members   []accountSetMemberFence
}

// Freeze the two original admissions against the immutable, cross-user
// command. Owner-specific expectations use each original user's own scope;
// they never substitute another user for Work's original actor or target.
func bindAccountSetFences(profile IdentifierAdmissionConfig, keys []session.CSRFKey, b identity.CommandBinding, prepared session.SessionSetTransition, caller, target session.SessionSetAuthorization) (accountSetFences, error) {
	before, err := prepared.Before().Bindings()
	if err != nil || b.ActorKind != authorization.SubjectUser || b.TenantID != before.TenantID || b.RecordID != before.ContainerID {
		return accountSetFences{}, identity.ForbiddenError{}
	}
	if before.Version == 0 {
		caller = target
	}
	if prepared.Caller() != caller.Admission.Session || prepared.Target() != target.Admission.Session {
		return accountSetFences{}, identity.ForbiddenError{}
	}
	first, directory, err := bindAccountSetMember(profile, keys, b, identity.UserID(b.ActorID), caller, true)
	if err != nil {
		return accountSetFences{}, err
	}
	if before.Version == 0 {
		if identity.UserID(b.ActorID) != b.UserID {
			return accountSetFences{}, identity.ForbiddenError{}
		}
		return accountSetFences{directory: directory, members: []accountSetMemberFence{first}}, nil
	}
	second, targetDirectory, err := bindAccountSetMember(profile, keys, b, b.UserID, target, false)
	if err != nil || directory != targetDirectory {
		return accountSetFences{}, identity.ForbiddenError{}
	}
	// This order remains stable when the same accounts reverse roles, even
	// in separate containers. The ordinary primary owners retain their locks.
	if identity.UserID(b.ActorID) > b.UserID {
		first, second = second, first
	}
	return accountSetFences{directory: directory, members: []accountSetMemberFence{first, second}}, nil
}

func bindAccountSetMember(profile IdentifierAdmissionConfig, keys []session.CSRFKey, b identity.CommandBinding, user identity.UserID, a session.SessionSetAuthorization, actor bool) (accountSetMemberFence, kernel.DirectoryAuthorityAdmission, error) {
	b.ActorID, b.UserID = identity.ActorID(user), user
	record := a.Admission.Session
	dir, credential, policy, err := OriginalSessionAdmission(profile, record, b)
	if err != nil {
		return accountSetMemberFence{}, kernel.DirectoryAuthorityAdmission{}, err
	}
	csrf, err := record.CSRFState().Bindings()
	if err != nil {
		return accountSetMemberFence{}, kernel.DirectoryAuthorityAdmission{}, identity.ForbiddenError{}
	}
	for _, key := range keys {
		if key.Version() == csrf.KeyVersion {
			return accountSetMemberFence{record, a.Synchronizer, key, credential, policy, actor}, dir, nil
		}
	}
	return accountSetMemberFence{}, kernel.DirectoryAuthorityAdmission{}, identity.ForbiddenError{}
}

// Require the original directory, credentials, authorization, exact sessions,
// families and synchronizers inside the transaction that changes the locator.
// This does not refresh or replace either admission.
func (f accountSetFences) require(ctx context.Context, w kernel.Work, c Config, owner kernel.FeatureExecutionContributor, prepared session.SessionSetTransition) error {
	if len(f.members) < 1 || len(f.members) > 2 {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, f.directory); err != nil {
		return err
	}
	for _, m := range f.members {
		if err := m.require(ctx, w, c, owner); err != nil {
			return err
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if preparedAcross(prepared, now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (m accountSetMemberFence) require(ctx context.Context, w kernel.Work, c Config, owner kernel.FeatureExecutionContributor) error {
	if m.actor {
		if _, err := w.RequireActiveActorCredential(ctx, owner, m.credential); err != nil {
			return err
		}
		if err := w.RequireActiveActorAuthorization(ctx, owner, m.policy); err != nil {
			return err
		}
	} else {
		if _, err := w.RequireActiveCredential(ctx, owner, m.credential); err != nil {
			return err
		}
		if err := w.RequireActiveUserAuthorization(ctx, owner, m.policy); err != nil {
			return err
		}
	}
	return RequireCSRF(ctx, w, c, m.record, m.synchronizer, m.csrfKey)
}
