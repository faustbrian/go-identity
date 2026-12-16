//go:build integration

package postgres

import (
	"bytes"
	"context"
	"strconv"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// Invoked from the existing password+TOTP native session fixture after its
// genuine current primary read succeeds. Seeded secondary rows are native
// session-reader fixtures, not a claim that password/TOTP comparison or public
// login ran here. Every positive actor comes from real cookie Get, never an
// invented GetResult. No successful reset/approval Work is exercised.
func testAdminMFAResetActorSourcePrepare(t *testing.T, ctx context.Context, pool *database.Pool, config SessionServiceConfig, original session.Session, issuedToken session.Token) {
	t.Helper()
	base, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	baseMFA, err := original.MFAAuthentication().Bindings()
	if err != nil || baseMFA.Method != "totp" {
		t.Fatal("actual password+TOTP fixture required", err)
	}
	csrfKey, err := session.NewCSRFKey(42, bytes.Repeat([]byte{74}, 32))
	if err != nil {
		t.Fatal(err)
	}
	originalWire, _, err := encodeRecord(original)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(base.TenantID), base.SessionID, originalWire); err != nil {
			t.Error("restore original owned password+TOTP record", err)
		}
	}()
	attachCSRF := func(spec session.SessionSpec, factor session.MFAAuthentication) (session.Session, session.CSRFToken) {
		t.Helper()
		token, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		state, err := token.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
		if err != nil {
			t.Fatal(err)
		}
		record, err := session.NewSessionWithPasswordMFAAndCSRF(spec, factor, state)
		if err != nil {
			t.Fatal(err)
		}
		return record, token
	}
	resetRecord, resetCSRF := attachCSRF(base, original.MFAAuthentication())
	resetWire, _, err := encodeRecord(resetRecord)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(base.TenantID), base.SessionID, resetWire); err != nil {
		t.Fatal(err)
	}
	resetCookie, err := session.NewCredential(session.CredentialCookie, issuedToken)
	if err != nil {
		t.Fatal(err)
	}
	resetRequest := session.GetRequest{TenantID: base.TenantID, Credential: resetCookie}

	// An independent native principal has its own user/password/policy/factor,
	// family/session, cookie and CSRF rows. Nothing borrows the resetter's cookie.
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	approverID := identity.UserID(newID())
	primaryID, completionID, factorID, continuationID := newID(), newID(), newID(), newID()
	seedCommand := func(id identity.CommandID, purpose string) {
		t.Helper()
		raw := mustCommandBytes(t, id)
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, string(base.TenantID), purpose); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, raw, string(base.TenantID), purpose); err != nil {
			t.Fatal(err)
		}
	}
	signupID := newID()
	seedCommand(signupID, "identity.password.signup")
	seedCommand(factorID, "identity.mfa.enable")
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, string(base.TenantID), string(approverID)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'reset-actor-password',1,'identity/password',1,true)`, string(base.TenantID), string(approverID)); err != nil {
		t.Fatal(err)
	}
	policyScope := authority.AuthorityScope{TenantID: authorization.TenantID(base.TenantID), SubjectID: authorization.SubjectID(approverID), PolicyNamespace: config.Profile.PolicyNamespace}
	if _, err := authority.InitializeAuthority(ctx, pool.Raw(), policyScope, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose) VALUES($1,$2,$3::numeric,1,$4,'identity.password.signup')`, string(base.TenantID), string(approverID), strconv.FormatUint(baseMFA.FactorAuthorityVersion, 10), mustCommandBytes(t, signupID)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at)
VALUES($1,$2,$3,2,1,1,'SHA1',6,30,0,'Fixture',decode('01','hex'),$4,'identity.mfa.enable',$5,$6,$5)`, string(base.TenantID), string(approverID), string(factorID), mustCommandBytes(t, factorID), baseMFA.VerifiedAt, baseMFA.ValidUntil); err != nil {
		t.Fatal(err)
	}
	approver := base
	approver.UserID, approver.SessionID, approver.FamilyID = approverID, string(newID()), string(newID())
	approver.Version, approver.FamilyVersion = 1, 1
	approver.Authentication.CredentialID = "reset-actor-password"
	approver.Authentication.CredentialVersion = 1
	approver.Authentication.Proof.ID, approver.Authentication.Proof.Subject = auth.ProofID(primaryID), string(approverID)
	approverToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	approver.Lookup, err = approverToken.Digest(config.Validation.LookupKeys[0], string(base.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	directoryKeys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: config.Profile.GlobalAuthorityID, TenantID: base.TenantID}, approverID)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := SessionAuthorityKeys(base.TenantID, approverID, approver.FamilyID, approver.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := policyScope.Key()
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(base.TenantID, approverID)
	if err != nil {
		t.Fatal(err)
	}
	bound := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	approver.Authority, err = session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bound(directoryKeys.Global), Tenant: bound(directoryKeys.Tenant), User: bound(directoryKeys.User), Identifier: bound(directoryKeys.Identifier), Credential: bound(directoryKeys.Credential), SessionFamily: bound(sessionKeys.Family), Session: bound(sessionKeys.Session), Authorization: bound(policyKey), Factor: session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: baseMFA.FactorAuthorityVersion}}})
	if err != nil {
		t.Fatal(err)
	}
	approverMFA := baseMFA
	approverMFA.CommandID, approverMFA.PrimaryCommandID, approverMFA.ContinuationID, approverMFA.FactorID = completionID, primaryID, continuationID, string(factorID)
	approverFactor, err := session.NewMFAAuthentication(approverMFA)
	if err != nil {
		t.Fatal(err)
	}
	approverRecord, approverCSRF := attachCSRF(approver, approverFactor)
	approverWire, expiry, err := encodeRecord(approverRecord)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(base.TenantID), approver.FamilyID, string(approverID), approver.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(base.TenantID), approver.SessionID, string(approverID), approver.FamilyID, int64(approver.Lookup.KeyVersion), approver.Lookup.Sum[:], expiry, approverWire); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, string(base.TenantID), approver.SessionID); err != nil {
			t.Error(err)
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM session_store.families WHERE tenant_id=$1 AND family_id=$2`, string(base.TenantID), approver.FamilyID); err != nil {
			t.Error(err)
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3`, string(base.TenantID), string(approverID), string(factorID)); err != nil {
			t.Error(err)
		}
	}()
	approverCookie, err := session.NewCredential(session.CredentialCookie, approverToken)
	if err != nil {
		t.Fatal(err)
	}
	approverRequest := session.GetRequest{TenantID: base.TenantID, Credential: approverCookie}
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: base.TenantID, UserID: "reset-target", AdministratorID: identity.ActorID(base.UserID), ApproverID: identity.ActorID(approverID), Target: mfa.AllFactors, ExpectedAuthorityVersion: 1, Reason: "native actor source fixture"})
	if err != nil {
		t.Fatal(err)
	}
	readNow := config.Validation.Clock.Now()
	config.Validation.Clock = sessionReadClock(func() time.Time { return readNow })
	source, err := NewAdminMFAResetActorSource(pool, config, csrfKey)
	if err != nil {
		t.Fatal(err)
	}
	resetActor, err := source.PrepareReset(ctx, intent, resetRequest, resetCSRF)
	if err != nil {
		t.Fatal("real reset cookie/CSRF source denied", err)
	}
	approvalActor, err := source.PrepareApproval(ctx, intent, approverRequest, approverCSRF)
	if err != nil {
		t.Fatal("independent real approval cookie/CSRF source denied", err)
	}
	for _, actor := range []AdminMFAResetActor{resetActor, approvalActor} {
		observed, err := actor.Original()
		if err != nil || !observed.Authenticated || observed.ValidateAt(config.Validation.Clock.Now()) != nil || actor.ValidUntil().IsZero() || actor.ValidUntil().After(observed.ValidUntil()) {
			t.Fatal("source lost actual original observation/cutoff", err)
		}
		spec, err := observed.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		remember, err := spec.Remember.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		factor, err := observed.Session.MFAAuthentication().Bindings()
		if err != nil {
			t.Fatal(err)
		}
		expectedCutoff := observed.ValidUntil()
		for _, cutoff := range []time.Time{spec.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(15 * time.Minute)} {
			if cutoff.Before(expectedCutoff) {
				expectedCutoff = cutoff
			}
		}
		if !actor.ValidUntil().Equal(expectedCutoff) {
			t.Fatal("source did not retain exact original exclusive minimum cutoff")
		}
		originalCutoff := actor.ValidUntil()
		readNow = readNow.Add(time.Second)
		if _, err := actor.Original(); err != nil || !actor.ValidUntil().Equal(originalCutoff) {
			t.Fatal("accessor renewed original cutoff", err)
		}
		if actor.CheckOriginalAt(originalCutoff) == nil || actor.CheckOriginalAt(originalCutoff.Add(time.Nanosecond)) == nil {
			t.Fatal("original exclusive cutoff was renewed")
		}
	}
	resetObserved, _ := resetActor.Original()
	approvalObserved, _ := approvalActor.Original()
	r, _ := resetObserved.Session.Bindings()
	a, _ := approvalObserved.Session.Bindings()
	if r.UserID == a.UserID || r.SessionID == a.SessionID || r.Lookup == a.Lookup {
		t.Fatal("independent preparation reused actor or session custody")
	}
	assertDenied := func(actor AdminMFAResetActor, err error) {
		t.Helper()
		if err == nil || !actor.ValidUntil().IsZero() {
			t.Fatal("wrong actor/cookie/CSRF returned native custody")
		}
	}
	denied, err := source.PrepareApproval(ctx, intent, resetRequest, resetCSRF)
	assertDenied(denied, err)
	denied, err = source.PrepareReset(ctx, intent, approverRequest, approverCSRF)
	assertDenied(denied, err)
	denied, err = source.PrepareReset(ctx, intent, resetRequest, approverCSRF)
	assertDenied(denied, err)
	denied, err = source.PrepareApproval(ctx, intent, approverRequest, resetCSRF)
	assertDenied(denied, err)
	unknownToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	unknownCookie, err := session.NewCredential(session.CredentialCookie, unknownToken)
	if err != nil {
		t.Fatal(err)
	}
	denied, err = source.PrepareReset(ctx, intent, session.GetRequest{TenantID: base.TenantID, Credential: unknownCookie}, resetCSRF)
	assertDenied(denied, err)
	wrong := intent.Spec()
	wrong.AdministratorID = "wrong-target-actor"
	wrongIntent, err := mfa.NewAdminMFAResetIntent(wrong)
	if err != nil {
		t.Fatal(err)
	}
	denied, err = source.PrepareReset(ctx, wrongIntent, resetRequest, resetCSRF)
	assertDenied(denied, err)
	t.Run("native approval capture commits keyed original", func(t *testing.T) {
		testAdminMFAResetApprovalCapture(t, ctx, pool, config, csrfKey, intent, resetRequest, resetCSRF, approverRequest, approverCSRF)
	})
}
