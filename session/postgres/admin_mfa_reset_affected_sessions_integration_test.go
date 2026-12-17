//go:build integration

package postgres

import (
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
	"github.com/jackc/pgx/v5"
)

type resetAffectedSessionSnapshot struct {
	state, payload, version, familyState, familyVersion string
}

type resetAffectedSessionControl struct {
	record  session.Session
	request session.GetRequest
	before  resetAffectedSessionSnapshot
	revoke  bool
}

type resetAffectedSessionFixture struct {
	config   SessionServiceConfig
	controls []resetAffectedSessionControl
	created  []session.Session
}

// seedAdminMFAResetAffectedSessionFixture is a hook for the genuine whole-reset
// fixture, not a second reset assembly. Target user and constrained active TOTP
// must already exist with the exact intent generation. Actor requests must be
// the genuine resetter/independent approver cookies and have distinct non-target
// subjects. The seeded records prove native reads and reset disposition, not a
// public password/TOTP authentication ceremony or session issuance.
func seedAdminMFAResetAffectedSessionFixture(t *testing.T, ctx context.Context, pool *database.Pool, config SessionServiceConfig, intent mfa.AdminMFAResetIntent, targetFactorID mfa.FactorID, actors ...session.GetRequest) *resetAffectedSessionFixture {
	t.Helper()
	i := intent.Spec()
	if intent.Validate() != nil || len(actors) != 2 || config.Profile.AuthenticationMethod != "password" || len(config.Validation.LookupKeys) == 0 {
		t.Fatal("exact native reset target and two actual password/TOTP actors required")
	}
	fixture := &resetAffectedSessionFixture{config: config}
	reader, err := NewMFAPasswordSessionService(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	for index, request := range actors {
		observed, err := reader.Get(ctx, request)
		if err != nil || !observed.Authenticated {
			t.Fatal("genuine actor cookie required", err)
		}
		s, err := observed.Session.Bindings()
		if err != nil || s.TenantID != i.TenantID || s.UserID == i.UserID {
			t.Fatal("non-target native actor scope required", err)
		}
		expected := i.AdministratorID
		if index == 1 {
			expected = i.ApproverID
		}
		if identity.ActorID(s.UserID) != expected {
			t.Fatal("actor cookie order must be resetter, approver")
		}
		fixture.controls = append(fixture.controls, resetAffectedSessionControl{record: observed.Session, request: request, before: readResetAffectedSessionSnapshot(t, ctx, pool, config, observed.Session)})
	}
	factors, err := mfapg.NewTOTPSessionFactorReader(pool, config.Repository.MaximumDuration)
	if err != nil {
		t.Fatal(err)
	}
	factor, err := factors.Read(ctx, i.TenantID, i.UserID, string(targetFactorID))
	if err != nil || factor.AuthorityVersion != i.ExpectedAuthorityVersion {
		t.Fatal("exact existing target factor generation required", err)
	}
	credentialID := "admin-reset-target-session-fixture-password"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,1,'identity/password',1,true)`, string(i.TenantID), string(i.UserID), credentialID); err != nil {
		t.Fatal(err)
	}
	policyScope := authority.AuthorityScope{TenantID: authorization.TenantID(i.TenantID), SubjectID: authorization.SubjectID(i.UserID), PolicyNamespace: config.Profile.PolicyNamespace}
	if _, err := authority.InitializeAuthority(ctx, pool.Raw(), policyScope, time.Second); err != nil {
		t.Fatal(err)
	}
	policy, err := authority.NewAuthorityStore(pool.Raw(), config.Repository.MaximumDuration)
	if err != nil {
		t.Fatal(err)
	}
	policyRecord, err := policy.Get(ctx, policyScope)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: config.Repository.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	directoryQuery := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: config.Profile.GlobalAuthorityID, TenantID: i.TenantID}
	directory, err := domain.GetDirectoryAuthority(ctx, directoryQuery)
	if err != nil || !directory.Enabled {
		t.Fatal("native target directory required", err)
	}
	status, err := domain.GetStatus(ctx, identity.UserStatusQuery{TenantID: i.TenantID, UserID: i.UserID})
	if err != nil {
		t.Fatal(err)
	}
	identifiers, err := domain.GetIdentifierState(ctx, identity.IdentifierQuery{TenantID: i.TenantID, UserID: i.UserID, MaximumIdentifiers: 128})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := domain.GetCredentialAuthority(ctx, identity.CredentialAuthorityQuery{TenantID: i.TenantID, UserID: i.UserID, CredentialID: identity.CredentialID(credentialID)})
	if err != nil {
		t.Fatal(err)
	}
	directoryKeys, err := kernel.KernelAuthorityKeys(directoryQuery, i.UserID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := policyScope.Key()
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey(i.TenantID, i.UserID)
	if err != nil {
		t.Fatal(err)
	}
	actor, _ := fixture.controls[0].record.Bindings()
	remember, err := actor.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	bound := func(key string, version uint64) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: version}
	}
	for _, dependent := range []bool{true, false} {
		now := config.Validation.Clock.Now().UTC().Truncate(time.Microsecond)
		s := session.SessionSpec{TenantID: i.TenantID, UserID: i.UserID, SessionID: string(newID()), FamilyID: string(newID()), Version: 1, FamilyVersion: 1, Audience: config.Profile.Audience, Remember: actor.Remember, IssuedAt: now, LastActivityAt: now}
		primaryID := newID()
		s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: credentialID, CredentialVersion: credential.Credential.Version, Proof: auth.Proof{ID: auth.ProofID(primaryID), Tenant: string(i.TenantID), Subject: string(i.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: s.Audience, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(5 * time.Minute)}}
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		s.Lookup, err = token.Digest(config.Validation.LookupKeys[0], string(i.TenantID))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := SessionAuthorityKeys(i.TenantID, i.UserID, s.FamilyID, s.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		vector := session.AuthoritySnapshotSpec{Global: bound(directoryKeys.Global, directory.GlobalVersion), Tenant: bound(directoryKeys.Tenant, directory.TenantVersion), User: bound(directoryKeys.User, status.AuthorityVersion), Identifier: bound(directoryKeys.Identifier, identifiers.AuthorityVersion), Credential: bound(directoryKeys.Credential, credential.AuthorityVersion), Authorization: bound(policyKey, policyRecord.Version), Session: bound(keys.Session, 1), SessionFamily: bound(keys.Family, 1)}
		if dependent {
			vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: bound(factorKey, factor.AuthorityVersion)}
		}
		s.Authority, err = session.NewAuthoritySnapshot(vector)
		if err != nil {
			t.Fatal(err)
		}
		var record session.Session
		if dependent {
			s.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
			metadata, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: newID(), PrimaryCommandID: primaryID, ContinuationID: newID(), ContinuationScopeDigest: [32]byte{19}, Method: "totp", FactorID: string(targetFactorID), EnrollmentVersion: factor.EnrollmentVersion, FactorAuthorityVersion: factor.AuthorityVersion, ContinuationVersion: 1, Remember: remember, VerifiedAt: now.Add(-time.Millisecond), ValidUntil: now.Add(time.Minute)})
			if err != nil {
				t.Fatal(err)
			}
			record, err = session.NewSessionWithPasswordMFA(s, metadata)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			record, err = session.NewSession(s)
			if err != nil {
				t.Fatal(err)
			}
		}
		wire, expiry, err := encodeRecord(record)
		if err != nil {
			t.Fatal(err)
		}
		schema := pgx.Identifier{config.Repository.Schema}.Sanitize()
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO `+schema+`.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(i.TenantID), s.FamilyID, string(i.UserID), now.Format(storedTimeLayout)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO `+schema+`.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(i.TenantID), s.SessionID, string(i.UserID), s.FamilyID, int64(s.Lookup.KeyVersion), s.Lookup.Sum[:], expiry, wire); err != nil {
			t.Fatal(err)
		}
		cookie, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		request := session.GetRequest{TenantID: i.TenantID, Credential: cookie}
		fixture.created = append(fixture.created, record)
		fixture.controls = append(fixture.controls, resetAffectedSessionControl{record: record, request: request, before: readResetAffectedSessionSnapshot(t, ctx, pool, config, record), revoke: dependent})
	}
	fixture.assertNativeReads(t, ctx, pool, false)
	return fixture
}

func readResetAffectedSessionSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, config SessionServiceConfig, record session.Session) resetAffectedSessionSnapshot {
	t.Helper()
	s, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{config.Repository.Schema}.Sanitize()
	var out resetAffectedSessionSnapshot
	if err := pool.Raw().QueryRow(ctx, `SELECT s.state,s.record::text,s.version::text,f.state,f.version::text FROM `+schema+`.sessions s JOIN `+schema+`.families f USING(tenant_id,family_id,user_id) WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.session_id=$3`, string(s.TenantID), string(s.UserID), s.SessionID).Scan(&out.state, &out.payload, &out.version, &out.familyState, &out.familyVersion); err != nil {
		t.Fatal(err)
	}
	if out.version != strconv.FormatUint(s.Version, 10) {
		t.Fatal("session row version split from original")
	}
	return out
}

// assertAfterReset is called after real Execute commits, then again after the
// rebuilt executor's original-command replay. It checks unchanged retained
// payload/versions/families for all four sessions, not only a revoked count.
func (f *resetAffectedSessionFixture) assertAfterReset(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, control := range f.controls {
		want := control.before
		if control.revoke {
			want.state = "revoked"
		}
		if got := readResetAffectedSessionSnapshot(t, ctx, pool, f.config, control.record); got != want {
			t.Fatal("reset changed an independent session or failed exact affected-row revocation")
		}
	}
	f.assertNativeReads(t, ctx, pool, true)
}

func (f *resetAffectedSessionFixture) assertNativeReads(t *testing.T, ctx context.Context, pool *database.Pool, after bool) {
	t.Helper()
	reader, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{Repository: f.config.Repository, Validation: f.config.Validation, Admission: SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{Verified: &f.config.Profile}, MFAPassword: &f.config.Profile}})
	if err != nil {
		t.Fatal(err)
	}
	for _, control := range f.controls {
		got, err := reader.Get(ctx, control.request)
		if err != nil || got.Authenticated != !(after && control.revoke) {
			t.Fatal("native cookie read did not preserve the exact reset disposition", err)
		}
	}
}

// cleanup removes only this helper's disposable fixture rows, before any parent
// teardown removes the target user. It never removes actors, factors or policy.
func (f *resetAffectedSessionFixture) cleanup(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	schema := pgx.Identifier{f.config.Repository.Schema}.Sanitize()
	for _, record := range f.created {
		s, err := record.Bindings()
		if err != nil {
			t.Error(err)
			continue
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM `+schema+`.sessions WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3`, string(s.TenantID), string(s.UserID), s.SessionID); err != nil {
			t.Error(err)
			continue
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM `+schema+`.families WHERE tenant_id=$1 AND user_id=$2 AND family_id=$3`, string(s.TenantID), string(s.UserID), s.FamilyID); err != nil {
			t.Error(err)
		}
	}
	if len(f.created) != 0 {
		s, err := f.created[0].Bindings()
		if err != nil {
			t.Error(err)
			return
		}
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3`, string(s.TenantID), string(s.UserID), "admin-reset-target-session-fixture-password"); err != nil {
			t.Error(err)
		}
	}
}
