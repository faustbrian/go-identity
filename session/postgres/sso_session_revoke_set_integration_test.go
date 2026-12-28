//go:build integration

package postgres

import (
	"bytes"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// TestSSOSessionRevokeSetPostgres proves an enterprise-signed-in caller can
// revoke its own other sessions, keeping its own session live, and revoke all
// its sessions including its own, for each enterprise method.
func TestSSOSessionRevokeSetPostgres(t *testing.T) {
	for _, method := range []string{"sso-saml", "sso-oauth2", "sso-oidc"} {
		for _, all := range []bool{false, true} {
			name := method + "/revoke-other"
			if all {
				name = method + "/revoke-all"
			}
			t.Run(name, func(t *testing.T) {
				f := newSSOSessionAccessFixture(t, method)
				history, err := (RevokeSetMigrationSource{Schema: "session_store", Version: 40}).Load(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.pool.Raw().Exec(f.ctx, history[0].UpSQL()); err != nil {
					t.Fatal("set revocation storage", err)
				}
				seedSSOSiblingSession(t, f, "enterprise-sibling")
				caller, err := f.reader.Get(f.ctx, f.request)
				if err != nil || !caller.Authenticated {
					t.Fatal("enterprise caller did not authenticate", err)
				}
				execution := IssueExecutorConfig{Repository: f.repository, Profile: IssueAdmissionConfig(f.profile), Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: revokeQueryPolicy{}, Clock: clock.System{}, PolicyID: "session-policy", PolicyVersion: 1, AuditRetentionVersion: 1}
				executor, err := ssoRevokeSetExecutor(f, RevokeSetExecutorConfig{Execution: execution, Sessions: f.reader})
				if err != nil {
					t.Fatal("enterprise set executor", err)
				}
				base, err := session.NewSetRevocationService(f.reader, executor, session.SetRevocationConfig{PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, MaximumSessions: 100, MaximumDuration: 2 * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				strict, err := session.NewCookieSetRevocationService(base, []session.CSRFKey{f.csrfKey})
				if err != nil {
					t.Fatal(err)
				}
				id, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				spec, _ := caller.Session.Bindings()
				subject, _ := spec.Authority.Bindings()
				var outcome identity.CommitOutcome
				var currentRevoked bool
				if all {
					out, err := strict.RevokeAll(f.ctx, session.RevokeAllInput{TenantID: spec.TenantID, Credential: f.request.Credential, CommandID: id, CorrelationID: "enterprise-revoke-all", IncludeCurrent: true, ExpectedSubjectVersion: subject.User.Version}, f.csrf)
					if err != nil {
						t.Fatal("an enterprise-signed-in caller could not revoke all its sessions", err)
					}
					outcome, currentRevoked = out.CommitOutcome, out.CurrentSessionRevoked
				} else {
					out, err := strict.RevokeOther(f.ctx, session.RevokeOtherInput{TenantID: spec.TenantID, Credential: f.request.Credential, CommandID: id, CorrelationID: "enterprise-revoke-other"}, f.csrf)
					if err != nil {
						t.Fatal("an enterprise-signed-in caller could not revoke its other sessions", err)
					}
					outcome, currentRevoked = out.CommitOutcome, out.CurrentSessionRevoked
				}
				if outcome != identity.CommitOutcomeCommitted || currentRevoked != all {
					t.Fatal("set revocation outcome", outcome, currentRevoked)
				}
				states := map[string]string{}
				rows, err := f.pool.Raw().Query(f.ctx, `SELECT session_id,state FROM session_store.sessions WHERE tenant_id='guest-tenant' AND user_id='enterprise-user'`)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					var id, state string
					if err := rows.Scan(&id, &state); err != nil {
						t.Fatal(err)
					}
					states[id] = state
				}
				rows.Close()
				wantCaller := "active"
				if all {
					wantCaller = "revoked"
				}
				if states["enterprise-access"] != wantCaller || states["enterprise-sibling"] != "revoked" || len(states) != 2 {
					t.Fatal("the set did not revoke exactly its semantics", states)
				}
				if current, err := f.reader.Get(f.ctx, f.request); all == (err == nil && current.Authenticated) {
					t.Fatal("the caller's own session state does not match the set", all, err)
				}
				if all {
					return
				}
				// The successor keeps its enterprise linkage: a second set
				// revocation re-admits it through the enterprise credential,
				// factor and organization fences.
				again, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				out, err := strict.RevokeOther(f.ctx, session.RevokeOtherInput{TenantID: spec.TenantID, Credential: f.request.Credential, CommandID: again, CorrelationID: "enterprise-revoke-other-successor"}, f.csrf)
				if err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted || out.CurrentSessionRevoked || out.RevokedCount != 0 {
					t.Fatal("the revoke-other successor lost its enterprise admission", out.CommitOutcome, err)
				}
			})
		}
	}
}

// TestSSOSessionRevokeSetOrganizationWithdrawnPostgres proves the set fences
// an enterprise caller's selected organization in Work, as revoke-one does:
// membership withdrawn after the authenticated read refuses the set and
// revokes nothing.
func TestSSOSessionRevokeSetOrganizationWithdrawnPostgres(t *testing.T) {
	for _, method := range []string{"sso-saml", "sso-oauth2", "sso-oidc"} {
		t.Run(method, func(t *testing.T) {
			f := newSSOSessionAccessFixture(t, method)
			history, err := (RevokeSetMigrationSource{Schema: "session_store", Version: 40}).Load(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, history[0].UpSQL()); err != nil {
				t.Fatal("set revocation storage", err)
			}
			seedSSOSiblingSession(t, f, "enterprise-sibling")
			execution := IssueExecutorConfig{Repository: f.repository, Profile: IssueAdmissionConfig(f.profile), Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: revokeQueryPolicy{}, Clock: clock.System{}, PolicyID: "session-policy", PolicyVersion: 1, AuditRetentionVersion: 1}
			executor, err := ssoRevokeSetExecutor(f, RevokeSetExecutorConfig{Execution: execution, Sessions: f.reader})
			if err != nil {
				t.Fatal("enterprise set executor", err)
			}
			caller, err := f.reader.Get(f.ctx, f.request)
			if err != nil || !caller.Authenticated {
				t.Fatal("enterprise caller did not authenticate", err)
			}
			spec, _ := caller.Session.Bindings()
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			op := session.RevokeOtherOperation()
			binding := identity.CommandBinding{CommandID: id, TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: spec.SessionID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: execution.PolicyID, PolicyVersion: execution.PolicyVersion, CorrelationID: "enterprise-revoke-other-withdrawn"}
			command, err := session.NewRevokeOtherCommand(binding, caller.Session, 100)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := f.reader.PrepareRevokeSetWithCSRF(caller, command, f.csrf, f.csrfKey)
			if err != nil {
				t.Fatal("retain original cookie/CSRF custody before withdrawal", err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE public.sso_session_membership SET active=false`); err != nil {
				t.Fatal(err)
			}
			if denied, err := executor.ExecuteRevokeSetWithCSRF(f.ctx, prepared); err == nil || denied.Receipt.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("the set reused a withdrawn organization authority", err)
			}
			var active, sets int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE tenant_id='guest-tenant' AND user_id='enterprise-user' AND state='active'),(SELECT count(*) FROM session_store.set_revocations)`).Scan(&active, &sets); err != nil || active != 2 || sets != 0 {
				t.Fatal("the refused set revoked sessions or kept history", active, sets, err)
			}
		})
	}
}

// seedSSOSiblingSession stores a second active session of the fixture's
// enterprise caller in its own family, built from the caller's record.
func seedSSOSiblingSession(t *testing.T, f ssoSessionAccessFixture, id string) {
	t.Helper()
	spec, err := f.record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.SessionID, spec.FamilyID = id, id+"-family"
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{83}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Lookup, err = token.Digest(key, string(spec.TenantID)); err != nil {
		t.Fatal(err)
	}
	keys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Session.ScopeKey, vector.SessionFamily.ScopeKey = keys.Session, keys.Family
	if spec.Authority, err = session.NewAuthoritySnapshot(vector); err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(f.csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(spec.TenantID), spec.FamilyID, string(spec.UserID), spec.IssuedAt.Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8::jsonb)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], expiry, wire); err != nil {
		t.Fatal("sibling session persistence", err)
	}
}

// ssoRevokeSetExecutor builds the cookie set executor for the fixture's
// enterprise method.
func ssoRevokeSetExecutor(f ssoSessionAccessFixture, c RevokeSetExecutorConfig) (*CookieRevokeSetExecutor, error) {
	keys := []session.CSRFKey{f.csrfKey}
	switch f.profile.AuthenticationMethod {
	case "sso-saml":
		return NewCookieRevokeSetExecutorWithSSOSAML(f.pool, c, keys, f.saml, nil)
	case "sso-oauth2":
		return NewCookieRevokeSetExecutorWithSSOOAuth2(f.pool, c, keys, f.oauth2)
	}
	c.SSOOIDC = &f.selection
	return NewCookieRevokeSetExecutor(f.pool, c, keys)
}
