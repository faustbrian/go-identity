//go:build integration

package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TestOrganizationMFAPasswordRevokeOtherCommitsPostgres proves, on its own
// fixture account, that an organization-selected password/MFA caller with
// current organization authority is admitted by the set executor's
// OrganizationPassword and OrganizationMFAPassword selection and commits
// revoke-other: only its sibling is revoked and it stays authenticated.
func TestOrganizationMFAPasswordRevokeOtherCommitsPostgres(t *testing.T) {
	f := newSessionOwnedMFAFixture(t)
	history, err := (RevokeSetMigrationSource{Schema: f.repository.Schema, Version: 40}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, history[0].UpSQL()); err != nil {
		t.Fatal("set revocation storage", err)
	}
	organizationBinding := session.AuthorityBinding{ScopeKey: "organization:owner-seam-revoke-set", Version: 4}
	// select stores method's password/MFA session with the fixture
	// organization selected and returns its record and bearer request.
	selectOrganization := func(t *testing.T) (session.Session, session.GetRequest) {
		t.Helper()
		record, token, _ := f.store(t, "otp", false, false)
		spec, _ := record.Bindings()
		vector, _ := spec.Authority.Bindings()
		vector.ActiveOrganizationID = "selected-revoke-set"
		vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: organizationBinding}
		if spec.Authority, err = session.NewAuthoritySnapshot(vector); err != nil {
			t.Fatal(err)
		}
		selected, err := session.NewSessionWithPasswordMFA(spec, record.MFAAuthentication())
		if err != nil {
			t.Fatal("organization-selected password/MFA record", err)
		}
		payload, _, err := encodeRecord(selected)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID, payload); err != nil {
			t.Fatal("organization-selected password/MFA storage", err)
		}
		credential, err := session.NewCredential(session.CredentialBearer, token)
		if err != nil {
			t.Fatal(err)
		}
		return selected, session.GetRequest{TenantID: spec.TenantID, Credential: credential}
	}
	caller, request := selectOrganization(t)
	sibling, siblingRequest := selectOrganization(t)
	now := f.validation.Clock.Now()
	owner := &organizationReaderOwner{observation: OrganizationSessionAuthorityObservation{OrganizationID: "selected-revoke-set", Authority: organizationBinding, ReadStartedAt: now.Add(-time.Second), ValidUntil: now.Add(15 * time.Second)}}
	organization := OrganizationPasswordSessionAdmission{Profile: f.profile, Authority: owner}
	reader, err := NewSelectedSessionService(f.pool, SelectedSessionServiceConfig{Repository: f.repository, Validation: f.validation, Admission: SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{Verified: &f.profile}, MFAPassword: &f.profile, OrganizationPassword: &organization, OrganizationMFAPassword: true}})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewRevokeSetExecutor(f.pool, RevokeSetExecutorConfig{Execution: f.execution(), Sessions: reader, MFAPassword: &f.profile, OrganizationPassword: &organization, OrganizationMFAPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := reader.Get(f.ctx, request)
	if err != nil || !observed.Authenticated {
		t.Fatal("organization-selected password/MFA caller cannot authenticate", err)
	}
	if other, err := reader.Get(f.ctx, siblingRequest); err != nil || !other.Authenticated {
		t.Fatal("organization-selected password/MFA sibling cannot authenticate", err)
	}
	spec, _ := observed.Session.Bindings()
	op := session.RevokeOtherOperation()
	b := revokeBinding()
	b.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b.TenantID, b.UserID, b.ActorID, b.RecordID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	command, err := session.NewRevokeOtherCommand(b, observed.Session, 100)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := reader.PrepareRevokeSet(observed, command)
	if err != nil {
		t.Fatal("organization-selected password/MFA set preparation", err)
	}
	owner.requires = 0
	result, err := executor.ExecuteRevokeSet(f.ctx, prepared)
	if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.RevokedCount != 1 || result.CurrentSessionRevoked {
		t.Fatal("organization-selected password/MFA caller could not revoke its other sessions", result.RevokedCount, err)
	}
	if owner.requires == 0 {
		t.Fatal("the committed set never fenced the caller's organization in Work")
	}
	callerSpec, _ := caller.Bindings()
	siblingSpec, _ := sibling.Bindings()
	var callerState, siblingState string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT state FROM session_store.sessions WHERE session_id=$1),(SELECT state FROM session_store.sessions WHERE session_id=$2)`, callerSpec.SessionID, siblingSpec.SessionID).Scan(&callerState, &siblingState); err != nil || callerState != "active" || siblingState != "revoked" {
		t.Fatal("revoke-other did not revoke exactly the sibling", callerState, siblingState, err)
	}
	if current, err := reader.Get(f.ctx, request); err != nil || !current.Authenticated {
		t.Fatal("revoke-other ended the organization-selected caller's own session", err)
	}
	if revoked, err := reader.Get(f.ctx, siblingRequest); err != nil || revoked.Authenticated {
		t.Fatal("the revoked sibling still authenticates", err)
	}
}
