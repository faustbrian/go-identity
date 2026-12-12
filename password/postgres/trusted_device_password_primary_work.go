package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

var _ sessionpg.TrustedDevicePasswordPrimary = (*SigninService)(nil)

// RequireTrustedDeviceIssuingPasswordPrimary checks the exact credential that
// created the authenticated locked device against this command's current
// password primary. The MFA owner supplies opaque live custody, never a request
// selector. Historical signatures and committed association must still verify,
// but the issuing proof need not remain fresh: device lifetime intentionally
// outlives that original comparison. This method performs no MFA-table reads,
// current admission, device mutation or proof renewal; propagate every error.
func (s *SigninService) RequireTrustedDeviceIssuingPasswordPrimary(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, locked mfapg.LockedTrustedDeviceCompletion, supplied session.Session) error {
	if ctx == nil || s == nil || s.mfa == nil || s.c.Repository.MaximumDuration <= 0 {
		return password.ErrPasswordWork
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	origin, err := locked.IssuingPasswordPrimary(ctx, w, owner, command)
	if err != nil {
		return err
	}
	record, err := trustedDevicePasswordCommandSession(command, supplied)
	if err != nil {
		return err
	}
	spec, _ := record.Bindings()
	bounded, stop := context.WithTimeout(ctx, s.c.Repository.MaximumDuration)
	defer stop()
	wire, digest, purpose, err := readTrustedDevicePasswordPrimaryRow(bounded, w, spec.TenantID, spec.UserID, origin)
	defer clear(wire)
	defer clear(digest)
	if err != nil {
		return err
	}
	if err := s.trustedDeviceIssuingPasswordPrimaryEvidence(wire, digest, purpose, origin, spec); err != nil {
		return err
	}
	return bounded.Err()
}

// RequireTrustedDevicePasswordPrimary authenticates the unchanged native
// password comparison in the exact trusted-device owner's protected Apply or
// final commit callback. It checks the original committed signed record and
// digest, browser intent, selected recipient and current password authority in
// the same Work, then applies this service's configured signin policy. It never
// signs a proof, upgrades assurance, consumes a device or opens a transaction.
// The completion owner separately fences the child, device, factor and session.
// Call before and after effects and during final commit; every error must abort.
func (s *SigninService) RequireTrustedDevicePasswordPrimary(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, scope mfa.ContinuationSpec, supplied session.Session, recipient kernel.RecipientRecord) error {
	if ctx == nil || s == nil || s.mfa == nil || s.c.Repository.MaximumDuration <= 0 {
		return password.ErrPasswordWork
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	original, ok := command.Feature()
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectAnonymousFlow, RecordRequirement: identity.FeatureRecordOmitted}
	if err != nil || !ok || original.Binding != binding || original.Operation != op || feature.Operation != op || feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || life.EventType != "session.created.v1" || life.BeforeVersion != 0 || life.AfterVersion != 0 {
		return identity.ForbiddenError{}
	}
	record, err := trustedDevicePasswordCommandSession(command, supplied)
	if err != nil {
		return err
	}
	spec, _ := record.Bindings()
	device, _ := record.TrustedDeviceAuthentication().Bindings()
	continuation, err := mfa.NewPartialAuthContinuation(scope)
	if err != nil {
		return err
	}
	digest, err := continuation.ScopeDigest()
	if err != nil || scope.TenantID != binding.TenantID || scope.SubjectID != identity.SubjectID(spec.UserID) || string(scope.SourcePreAuthID) != binding.AnonymousFlowID || identity.CommandID(scope.ID) != device.ContinuationID || scope.Version != device.ContinuationVersion || digest != device.ContinuationScopeDigest || string(scope.PrimaryProofID) != string(device.PrimaryCommandID) || scope.FactorVersion != device.FactorAuthorityVersion {
		return identity.ForbiddenError{}
	}
	bounded, stop := context.WithTimeout(ctx, s.c.Repository.MaximumDuration)
	defer stop()
	flow, err := sessionpg.ReadPreAuth(bounded, w, s.c.Session, scope.TenantID, scope.SourcePreAuthID)
	if err != nil {
		return err
	}
	browser, _ := flow.Bindings()
	remember, rememberErr := scope.RememberPolicy.Bindings()
	originalRemember, originalRememberErr := browser.Binding.Intent.Remember.Bindings()
	if rememberErr != nil || originalRememberErr != nil || remember != originalRemember || browser.Binding.Intent.Action != s.operation().OperationID || browser.Binding.Intent.PolicyID != s.c.PolicyID || browser.Binding.Intent.PolicyVersion != scope.PolicyVersion || browser.Binding.Intent.Origin != scope.Origin {
		return identity.ForbiddenError{}
	}
	a, _ := spec.Authority.Bindings()
	query := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: s.c.Profile.GlobalAuthorityID, TenantID: scope.TenantID}
	keys, keysErr := kernel.KernelAuthorityKeys(query, spec.UserID)
	policy := authoritypg.AuthorityScope{TenantID: authorization.TenantID(scope.TenantID), SubjectID: authorization.SubjectID(spec.UserID), PolicyNamespace: s.c.Profile.PolicyNamespace}
	policyKey, policyKeyErr := policy.Key()
	if keysErr != nil || policyKeyErr != nil || a.Global.ScopeKey != keys.Global || a.Tenant.ScopeKey != keys.Tenant || a.User.ScopeKey != keys.User || a.Identifier.ScopeKey != keys.Identifier || a.Credential.ScopeKey != keys.Credential || a.Authorization.ScopeKey != policyKey {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(bounded, owner, kernel.DirectoryAuthorityAdmission{Query: query, GlobalVersion: a.Global.Version, TenantVersion: a.Tenant.Version}); err != nil {
		return err
	}
	metadata := spec.Authentication
	credential := kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: identity.CredentialID(metadata.CredentialID), TenantID: scope.TenantID, UserID: spec.UserID, Kind: identity.CredentialPassword, Owner: "identity/password", Version: metadata.CredentialVersion}, UserAuthorityVersion: a.User.Version, IdentifierAuthorityVersion: a.Identifier.Version, CredentialAuthorityVersion: a.Credential.Version}
	if _, err := w.RequireRecipientCredential(bounded, owner, recipient, credential); err != nil {
		return err
	}
	if err := authoritypg.RequireAuthority(bounded, w, policy, a.Authorization.Version, s.c.Repository.MaximumDuration); err != nil {
		if errors.Is(err, authoritypg.ErrAuthorityDenied) {
			return identity.ForbiddenError{}
		}
		return err
	}
	// Retention writers acquire current user authority before primary history.
	// Keep that order; these structural admission inputs confer no authority
	// until the unchanged signed original has also authenticated below.
	primary, err := s.readTrustedDevicePasswordPrimary(bounded, w, scope, spec, recipient)
	if err != nil {
		return err
	}
	defer clear(primary.Signature)
	if err := s.RequireSigninPolicy(bounded, w, owner, command, spec.UserID); err != nil {
		return err
	}
	// Admission locks preserve versions, not wall-clock validity. A configured
	// policy may have waited, so the original primary must still be unexpired.
	now, err := w.DatabaseTime(bounded)
	if err != nil {
		return err
	}
	if now.Before(spec.IssuedAt) || !now.Before(scope.ExpiresAt) || primary.Proof.Validate(auth.ProofUse{Tenant: string(scope.TenantID), Subject: string(scope.SubjectID), Audience: s.c.Profile.Audience, Purpose: session.PasswordMFAPrimaryPurpose, Now: now}) != nil {
		return identity.ForbiddenError{}
	}
	return bounded.Err()
}

func (s *SigninService) readTrustedDevicePasswordPrimary(ctx context.Context, w kernel.Work, scope mfa.ContinuationSpec, record session.SessionSpec, recipient kernel.RecipientRecord) (mfaSigninPrimary, error) {
	wire, digest, purpose, err := readTrustedDevicePasswordPrimaryRow(ctx, w, scope.TenantID, identity.UserID(scope.SubjectID), identity.CommandID(scope.PrimaryProofID))
	defer clear(wire)
	defer clear(digest)
	if err != nil {
		return mfaSigninPrimary{}, err
	}
	if purpose != s.operation().OperationID {
		return mfaSigninPrimary{}, identity.ForbiddenError{}
	}
	return s.trustedDevicePasswordPrimaryEvidence(wire, digest, scope, record, recipient)
}

func trustedDevicePasswordCommandSession(command identity.Command, supplied session.Session) (session.Session, error) {
	record, err := sessionpg.TrustedDeviceCompletionSession(command)
	if err != nil {
		return session.Session{}, err
	}
	expected, err := sessionpg.TrustedDeviceCompletionSessionFields(record)
	submitted, submittedErr := sessionpg.TrustedDeviceCompletionSessionFields(supplied)
	if err != nil || submittedErr != nil || !bytes.Equal(expected[0].Value.Bytes, submitted[0].Value.Bytes) {
		return session.Session{}, identity.ForbiddenError{}
	}
	return record, nil
}

// Both callers clear returned bytes, including partial reads on failure.
func readTrustedDevicePasswordPrimaryRow(ctx context.Context, w kernel.Work, tenant identity.TenantID, user identity.UserID, origin identity.CommandID) ([]byte, []byte, string, error) {
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(origin))
	if err != nil || len(command) != 16 {
		return nil, nil, "", identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, readTrustedDevicePasswordPrimarySQL, string(tenant), string(user), command, maximumSigninRecordBytes, string(origin))
	if err != nil {
		return nil, nil, "", err
	}
	var wire, digest []byte
	var purpose string
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return wire, digest, "", err
		}
		return wire, digest, "", identity.ForbiddenError{}
	}
	if err := rows.Scan(&wire, &digest, &purpose); err != nil {
		return wire, digest, "", err
	}
	if rows.Next() {
		return wire, digest, "", identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return wire, digest, "", err
	}
	rows.Close()
	return wire, digest, purpose, nil
}

// The original comparison owner writes this immutable row atomically with its
// challenge command. A pending/aborted command cannot authenticate that history.
const readTrustedDevicePasswordPrimarySQL = `SELECT CASE WHEN octet_length(p.record)<=$4 THEN p.record ELSE ''::bytea END,p.record_digest,p.purpose
 FROM identity_password.mfa_primary_records p
 JOIN identity.commands c USING(tenant_id,purpose,command_id)
 WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.command_id=$3 AND p.proof_id=$5
 AND c.state='committed' FOR SHARE OF p,c`
