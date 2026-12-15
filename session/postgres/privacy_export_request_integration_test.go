//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// This proves native source authentication and keyed preparation, not password
// comparison, child proof issuance or complete queued export admission.
func TestPrivacyExportRequestPreparesFromNativePrimary(t *testing.T) {
	ctx, pool, domain := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{
		kernel.PrivacyExportMigrationSource{Base: kernel.MigrationSource{}, Version: 100},
		kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 101},
		CSRFMigrationSource{Schema: "session_store", Version: 102},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	prototype, req, record := privacyExportRequestIntentFixture(t)
	spec, _ := record.Bindings()
	now := time.Now().UTC().Truncate(time.Microsecond)
	clock := issueTestClock{now: now}
	spec.IssuedAt, spec.LastActivityAt = now, now
	spec.Authentication.Proof.IssuedAt, spec.Authentication.Proof.ExpiresAt = now.Add(-time.Minute), now.Add(time.Minute)
	lookup, err := session.NewDigestKey(1, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(lookup, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(1, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err = session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	payload, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.global_authorities(authority_id,version) VALUES('deployment-a',1);
 INSERT INTO identity.tenant_authorities(tenant_id,version,enabled) VALUES($1,2,true);
 INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version,privacy_epoch) VALUES($1,$2,'active',4,5,6,7,6);
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'password-a',1,'identity/password',9,true)`, pgx.QueryExecModeSimpleProtocol, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal(err)
	}
	policyScope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(spec.TenantID), PolicyNamespace: "users", SubjectID: authorization.SubjectID(spec.UserID)}
	if _, err := authoritypg.InitializeAuthority(ctx, pool.Raw(), policyScope, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE authorization_subject_authorities SET version=8 WHERE tenant_id=$1 AND subject_id=$2`, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,4,'active',$4)`, string(spec.TenantID), spec.FamilyID, string(spec.UserID), now.Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,3,4,'active',1,$5,$6,$7)`, string(spec.TenantID), spec.SessionID, string(spec.UserID), spec.FamilyID, spec.Lookup.Sum[:], expiry, payload); err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	req.Source = session.GetRequest{TenantID: spec.TenantID, Credential: credential}
	req.CSRF, req.Origin = csrf, "https://identity.example.test"
	policyAllowed := true
	policy := issueDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		outcome := authorization.Deny
		if policyAllowed && dc.Request.Subject.ID == authorization.SubjectID(spec.UserID) && dc.Request.Tenant == authorization.TenantID(spec.TenantID) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: 9}, nil
	})
	config := prototype.config
	config.Source = SessionServiceConfig{Repository: Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: config.Source.Profile,
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "service-a", Clock: clock, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}}
	config.Authorization, config.Origin, config.CSRF = policy, req.Origin, csrfKey
	native, err := NewRepositoryWithPrivacyExportAdmission(pool, config.Source.Repository, PrivacyExportAdmissionConfig(config.Source.Profile))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := capability.NewHMACSHA256Signer("privacy-test", bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := capability.NewKeySet([]capability.Key{{Issuer: req.Origin, ID: "privacy-test", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	crypto := capability.ServiceConfig{Issuer: req.Origin, Signer: signer, Resolver: trust, Clock: clock.Now, Limits: capability.DefaultLimits()}
	issuer, err := capabilitypg.NewIssuer(capabilitypg.IssuerConfig{Crypto: crypto, Audience: "privacy-test", CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {4}}, PreparationTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, native, audits, issuer, capabilitypg.NewParticipant()})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kernel.NewRequestKeyConfig("privacy-request-test", [32]byte{5}, kernel.CommandQueryPolicy{Authorization: policy, Clock: clock, PolicyVersion: 9})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: 2 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {6}}}, keys)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := kernel.NewPrivacyExportUnitOfWork(coordinator, kernel.PrivacyExportUnitOfWorkConfig{EvidenceKey: evidence, RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := capability.NewService(crypto)
	if err != nil {
		t.Fatal(err)
	}
	service, err := identity.NewPrivacyExportService(owner, caps, policy, func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: config.PolicyID, PolicyVersion: 9, Reason: "owner"}, nil
	}, identity.PrivacyExportConfig{Query: identity.UserQueryConfig{Clock: clock, MaximumDuration: 2 * time.Second, PolicyID: config.PolicyID, PolicyVersion: 9, RedactionReasons: []identity.PolicyReason{"owner"}, ValidateCanonicalUserID: func(_ context.Context, id identity.UserID) error {
		_, err := identity.ParseSubjectID(string(id))
		return err
	}}, ProofIssuer: req.Origin, ProofAudience: "privacy-test", MaximumProofAge: time.Minute, EvidenceKeys: []identity.PrivacyExportEvidenceKey{evidence}})
	if err != nil {
		t.Fatal(err)
	}
	config.Service, config.Owner, config.Coordinator = service, owner, coordinator
	preparer, err := NewPrivacyExportRequestPreparer(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	admissions := 0
	prepared, err := preparer.PrepareAdmitted(ctx, req, func(_ context.Context, tenant identity.TenantID, user identity.UserID) error {
		if tenant != spec.TenantID || user != spec.UserID {
			t.Fatal("quota did not receive actual native subject")
		}
		admissions++
		return nil
	})
	if err != nil || admissions != 1 || !prepared.RequiresReauthentication() {
		t.Fatal("native source preparation denied", err)
	}
	original, err := prepared.IntentForReauthentication()
	if err != nil || original.ExpectedIdentityVersion != 4 || original.ExpectedAuthorityVersion != 5 || original.ExpectedPrivacyEpoch != 6 || original.SessionID != spec.SessionID {
		t.Fatal("native state lost", err)
	}
	missingProof, err := preparer.Request(ctx, prepared, capability.Proof{})
	if err == nil || missingProof.CommandID != original.Binding.CommandID || missingProof.CommitOutcome != identity.CommitOutcomeUnknown || missingProof.ExportID != "" || missingProof.Status != "" {
		t.Fatalf("pre-owner proof refusal attested native rollback: command_preserved=%v outcome=%v err=%v", missingProof.CommandID == original.Binding.CommandID, missingProof.CommitOutcome, err)
	}
	policyAllowed = false
	recovery := prepared
	recovery.replay = true
	deniedRecovery, err := preparer.Request(ctx, recovery, capability.Proof{})
	if err == nil || deniedRecovery.CommandID != original.Binding.CommandID || deniedRecovery.CommitOutcome != identity.CommitOutcomeUnknown || deniedRecovery.ExportID != "" || deniedRecovery.Status != "" {
		t.Fatalf("current native recovery refusal lost original scope: command_preserved=%v outcome=%v err=%v", deniedRecovery.CommandID == original.Binding.CommandID, deniedRecovery.CommitOutcome, err)
	}
	policyAllowed = true
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=8,privacy_epoch=10 WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal(err)
	}
	again, err := preparer.Prepare(ctx, req)
	if err != nil {
		t.Fatal("absent command key could not preserve original mapping", err)
	}
	current, _ := again.IntentForReauthentication()
	if current.Binding.CommandID != original.Binding.CommandID || current.ExpectedIdentityVersion != 8 || current.ExpectedPrivacyEpoch != 10 {
		t.Fatal("absent original command lost key or reused mutable state")
	}
	for _, variant := range []string{"origin", "csrf", "policy", "quota", "session-revoked"} {
		t.Run(variant, func(t *testing.T) {
			changed := req
			policyAllowed = true
			admit := func(context.Context, identity.TenantID, identity.UserID) error { return nil }
			switch variant {
			case "origin":
				changed.Origin = "https://other.example.test"
			case "csrf":
				changed.CSRF, _ = session.NewCSRFToken()
			case "policy":
				policyAllowed = false
			case "quota":
				admit = func(context.Context, identity.TenantID, identity.UserID) error {
					return errors.New("synthetic quota denial")
				}
			case "session-revoked":
				if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID); err != nil {
					t.Fatal(err)
				}
			}
			if result, err := preparer.PrepareAdmitted(ctx, changed, admit); err == nil || result.owner != nil {
				t.Fatal("denied native source acquired preparation", err)
			}
		})
	}
}
