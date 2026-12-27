//go:build integration

package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// These password/factor/passkey markers and audit/outbox sinks are fixture-only
// trusted adapters. The test exercises the real kernel service, original fences,
// authorization CAS, account barrier, journal and transaction, not native leaf
// cryptographic proof or production audit/outbox interoperability.
type anonymizeServicePasswordFixture struct {
	deadline time.Time
	consumed int
}

func (*anonymizeServicePasswordFixture) CustodyDigest() ([32]byte, error) {
	return [32]byte{31}, nil
}

func (p *anonymizeServicePasswordFixture) Deadline() (time.Time, error) {
	return p.deadline, nil
}

func (p *anonymizeServicePasswordFixture) ConsumeUserAnonymizePassword(ctx context.Context, w UserAnonymizePasswordWork) error {
	p.consumed++
	spec, digest, err := w.Intent()
	if err != nil || digest != ([32]byte{31}) {
		return identity.UnavailableError{}
	}
	directory := DirectoryAuthorityAdmission{Query: DirectoryAuthorityQuery{GlobalAuthorityID: "deployment", TenantID: spec.Binding.TenantID}, GlobalVersion: 1, TenantVersion: 1}
	credential := CredentialAdmission{Credential: identity.CredentialRef{TenantID: spec.Binding.TenantID,
		UserID: identity.UserID(spec.Binding.ActorID), ID: "original-password", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 1},
		UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}
	actor := UserAuthorizationAdmission{Scope: authority.AuthorityScope{TenantID: "test-tenant", PolicyNamespace: "identity-self", SubjectID: "test-admin"}, Version: 1}
	if err := w.RequireOriginal(ctx, directory, credential, actor); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil || !now.Before(p.deadline) {
		return identity.ForbiddenError{}
	}
	_, err = w.Exec(ctx, `UPDATE public.identity_test_anonymize_password SET consumed=true WHERE NOT consumed`)
	return err
}

type anonymizeServiceAuditFixture struct{ fail bool }

func (*anonymizeServiceAuditFixture) Descriptor() ContributorDescriptor {
	return (&domainAuditPhase{}).Descriptor()
}

func (p *anonymizeServiceAuditFixture) PersistAudits(ctx context.Context, w Work) error {
	records, err := w.StagedAudits()
	if err != nil || len(records) != 1 {
		return identity.UnavailableError{}
	}
	staged := records[0]
	r := staged.Record
	if staged.Plan.RetentionPolicyVersion != 11 || r.Attributes()["retention.class"] != "protected" ||
		r.Action() != identity.UserAnonymizeOperation || r.Subject().Type() != "user" || r.Subject().ID() != "target-user" {
		return identity.UnavailableError{}
	}
	if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_anonymize_audits
 (event_id,command_id,succeeded,retention_class) VALUES($1,$2,$3,$4)`, r.ID(), string(w.state.binding.CommandID), r.Outcome() == audit.OutcomeSucceeded, r.Attributes()["retention.class"]); err != nil {
		return err
	}
	if p.fail {
		return identity.UnavailableError{}
	}
	return nil
}

type anonymizeServiceLifecycleFixture struct{ fail bool }

func (*anonymizeServiceLifecycleFixture) Descriptor() ContributorDescriptor {
	return (&domainLifecyclePhase{}).Descriptor()
}

func (p *anonymizeServiceLifecycleFixture) PersistLifecycle(ctx context.Context, w Work) error {
	events, err := w.StagedLifecycle()
	if err != nil || len(events) != 1 {
		return identity.UnavailableError{}
	}
	e := events[0]
	if e.TenantID != "test-tenant" || e.UserID != "target-user" || e.SubjectType != "user" || e.SubjectID != "target-user" ||
		e.OperationID != identity.UserAnonymizeOperation || e.EventType != userAnonymizeRequestedEvent || e.CascadeID == "" || e.CascadeGeneration != 1 ||
		e.CommandID != w.state.binding.CommandID || e.ID != lifecycleEventID(e.CommandID, 0) || e.BeforeVersion != 3 || e.AfterVersion != 4 {
		return identity.UnavailableError{}
	}
	if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_anonymize_events
 (event_id,command_id,cascade_id,generation,before_version,after_version,occurred_at)
 VALUES($1,$2,$3,$4::numeric,$5::numeric,$6::numeric,$7)`, e.ID, string(e.CommandID), string(e.CascadeID), e.CascadeGeneration, e.BeforeVersion, e.AfterVersion, e.OccurredAt); err != nil {
		return err
	}
	if p.fail {
		return identity.UnavailableError{}
	}
	return nil
}

func TestUserAnonymizeServiceNativeAdmissionAndRecovery(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t)
}

// userAnonymizeAdmissionCheck runs on the committed held-target admission,
// after the session applications and every pending-state check of the
// harness, with the frozen consumer contracts. A check may therefore
// terminalize the cascade, as settlement does.
type userAnonymizeAdmissionCheck func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract)

// proveUserAnonymizeServiceAdmission proves every admission mode; given after
// checks it runs only held-target and hands them the admission.
func proveUserAnonymizeServiceAdmission(t *testing.T, after ...userAnonymizeAdmissionCheck) {
	modes := []string{"held-target", "pending-status", "passkey-failure", "audit-failure", "outbox-failure"}
	if len(after) != 0 {
		modes = []string{"held-target"}
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			ctx, pool := lifecyclePositionDatabase(t)
			base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
			credentials := CredentialMigrationSource{Base: base, Version: 12}
			fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
			installUnlinkPreparationHistory(t, ctx, pool, UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15})
			authorizationSchema, err := authority.AuthoritySchemaMigration(16)
			if err != nil {
				t.Fatal(err)
			}
			const data = `INSERT INTO identity.global_authorities(authority_id,version) VALUES('deployment',1);
INSERT INTO identity.tenant_authorities(tenant_id,version,enabled) VALUES('test-tenant',1,true);
INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,identifier_version,credential_version,legal_hold,legal_hold_version) VALUES
 ('test-tenant','test-admin','active',1,1,1,1,1,false,1),
 ('test-tenant','target-user','active',3,5,7,17,19,true,9),
 ('other-tenant','target-user','active',3,5,7,17,19,true,9);
INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('test-tenant','test-admin','original-password',1,'identity/password',1,true);
INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version) VALUES
 ('test-tenant','identity-self','test-admin',1),('test-tenant','identity-self','target-user',6),
 ('test-tenant','other-policy','target-user',11),('other-tenant','identity-self','target-user',13);
CREATE TABLE public.identity_test_anonymize_password(consumed boolean NOT NULL);
INSERT INTO public.identity_test_anonymize_password VALUES(false);
CREATE TABLE public.identity_test_anonymize_leaves(owner text PRIMARY KEY,version integer NOT NULL);
INSERT INTO public.identity_test_anonymize_leaves VALUES('identity/mfa',1),('passkey',1);
CREATE TABLE public.identity_test_anonymize_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,succeeded boolean NOT NULL,retention_class text NOT NULL);
CREATE TABLE public.identity_test_anonymize_events(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,cascade_id text NOT NULL,generation numeric NOT NULL,
 before_version numeric NOT NULL,after_version numeric NOT NULL,occurred_at timestamptz NOT NULL);`
			if _, err := pool.Raw().Exec(ctx, directoryAuthoritySchemaSQL+authorizationSchema.Up+data); err != nil {
				t.Fatal("seed disposable actor, held target and trusted fixture sinks", err)
			}
			repo, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			spec := anonymizationProofIntent()
			contracts := testUserAnonymizeContracts()
			spec.ConsumerManifestSHA256, err = UserAnonymizeConsumerManifestDigest(contracts)
			if err != nil {
				t.Fatal(err)
			}
			command, err := identity.NewUserAnonymizeCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
			proof := &anonymizeServicePasswordFixture{deadline: time.Now().UTC().Add(time.Minute)}
			prepared, policyCalls := 0, 0
			allow := true
			leaf := func(owner string) func(context.Context, UserAnonymizeAuthorityWork) error {
				return func(call context.Context, w UserAnonymizeAuthorityWork) error {
					bound, err := w.TargetFor(owner)
					if err != nil || bound != spec {
						return identity.UnavailableError{}
					}
					count, err := w.Exec(call, `UPDATE public.identity_test_anonymize_leaves SET version=version+1 WHERE owner=$1 AND version=1`, owner)
					if err != nil || count != 1 || mode == "passkey-failure" && owner == anonymizePasskeyOwner {
						return identity.UnavailableError{}
					}
					return nil
				}
			}
			compose := func(revision uint64) *UserAnonymizeService[struct{}] {
				t.Helper()
				registry, err := NewContributorRegistry([]Contributor{repo, &anonymizeServiceAuditFixture{fail: mode == "audit-failure"}, &anonymizeServiceLifecycleFixture{fail: mode == "outbox-failure"}})
				if err != nil {
					t.Fatal(err)
				}
				policy := &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: revision, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
					policyCalls++
					outcome := authorization.Deny
					if allow {
						outcome = authorization.Allow
					}
					return authorization.Decision{Outcome: outcome, Revision: dc.PolicyRevision}, nil
				})}
				coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second,
					CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: policy, QueryPolicy: policy})
				if err != nil {
					t.Fatal(err)
				}
				service, err := NewUserAnonymizeService(coordinator, repo, UserAnonymizeServiceConfig[struct{}]{
					RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: contracts,
					PreparePassword: func(context.Context, identity.Command, struct{}) (UserAnonymizePasswordAdmission, error) {
						prepared++
						return proof, nil
					}, AdvanceFactor: leaf(anonymizeFactorOwner), AdvancePasskey: leaf(anonymizePasskeyOwner),
				})
				if err != nil {
					t.Fatal("compose actual anonymization service", err)
				}
				return service
			}
			service := compose(3)
			result, requestErr := service.Request(ctx, command, struct{}{})
			committed := mode == "held-target" || mode == "pending-status"
			if prepared != 1 || proof.consumed != 1 {
				t.Fatal("request bypassed its original password owner")
			}
			if committed {
				if requestErr != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.UserAnonymize == nil {
					t.Fatal("held target did not commit pending admission", requestErr)
				}
				r := result.UserAnonymize
				if r.Status != identity.RevocationPending || !r.LegalHold || r.LegalHoldVersion != 9 || r.Generation != 1 ||
					r.UserVersion != 4 || r.AuthorityVersion != 6 || r.PrivacyEpoch != 8 || r.ConsumerManifestSHA256 != spec.ConsumerManifestSHA256 {
					t.Fatal("admission lost its original hold, authority or pending receipt")
				}
			} else if requestErr == nil || result.Outcome == identity.CommitOutcomeCommitted || result.UserAnonymize != nil || result.AuditEventID != "" {
				t.Fatal("later trusted adapter failure returned success", requestErr)
			}

			var status, disposition, user, userAuthority, privacy, identifier, credential, targetAuthority string
			var consumed bool
			var advancedLeaves, cascades, owners, events, successes, journalSuccess int
			if err := pool.Raw().QueryRow(ctx, `SELECT u.status,u.privacy_disposition,u.version::text,u.authority_version::text,u.privacy_epoch::text,
 u.identifier_version::text,u.credential_version::text,a.version::text,
 (SELECT consumed FROM public.identity_test_anonymize_password),
 (SELECT count(*) FROM public.identity_test_anonymize_leaves WHERE version=2),
 (SELECT count(*) FROM identity.user_anonymize_cascades),
 (SELECT count(*) FROM identity.user_anonymize_consumers),
 (SELECT count(*) FROM public.identity_test_anonymize_events),
 (SELECT count(*) FROM public.identity_test_anonymize_audits WHERE succeeded),
 (SELECT count(*) FROM identity.commands WHERE state='committed')
 FROM identity.users u JOIN authorization_subject_authorities a ON a.tenant_id=u.tenant_id AND a.subject_id=u.user_id AND a.policy_namespace='identity-self'
 WHERE u.tenant_id='test-tenant' AND u.user_id='target-user'`).Scan(&status, &disposition, &user, &userAuthority, &privacy, &identifier, &credential,
				&targetAuthority, &consumed, &advancedLeaves, &cascades, &owners, &events, &successes, &journalSuccess); err != nil {
				t.Fatal("read actual committed or rolled-back state", err)
			}
			if committed {
				if status != "suspended" || disposition != "anonymization-pending" || user != "4" || userAuthority != "6" || privacy != "8" || identifier != "18" ||
					credential != "20" || targetAuthority != "7" || !consumed || advancedLeaves != 2 || cascades != 1 || owners != 28 || events != 1 || successes != 1 || journalSuccess != 1 {
					t.Fatal("committed admission did not bind denial, original proof, authority and all pending owners")
				}
			} else if status != "active" || disposition != "idle" || user != "3" || userAuthority != "5" || privacy != "7" || identifier != "17" || credential != "19" ||
				targetAuthority != "6" || consumed || advancedLeaves != 0 || cascades != 0 || owners != 0 || events != 0 || successes != 0 || journalSuccess != 0 {
				t.Fatal("late failure retained proof, authority, pending state or successful events")
			}
			if !committed && !errors.As(requestErr, new(identity.UnknownCommitError)) {
				// A replay of the aborted command answers with its original
				// attempt's class, not a bare not-committed receipt. An unknown
				// original left the command pending, so it has no class yet.
				again, againErr := service.Request(ctx, command, struct{}{})
				if again.Outcome == identity.CommitOutcomeCommitted || againErr == nil || reflect.TypeOf(againErr) != reflect.TypeOf(requestErr) {
					t.Fatalf("replay answered %T, original %T", againErr, requestErr)
				}
			}
			if committed {
				proveUserAnonymizeReplayAfterAuthorityErasure(t, ctx, pool, service, spec, command, result)
				// Each replay and the refused new command prepared the proof.
				prepared -= 3
			}
			var unrelated int
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM authorization_subject_authorities WHERE
 (tenant_id='test-tenant' AND policy_namespace='identity-self' AND subject_id='test-admin' AND version=1) OR
 (tenant_id='test-tenant' AND policy_namespace='other-policy' AND subject_id='target-user' AND version=11) OR
 (tenant_id='other-tenant' AND policy_namespace='identity-self' AND subject_id='target-user' AND version=13))+
 (SELECT count(*) FROM identity.users WHERE tenant_id='other-tenant' AND user_id='target-user' AND status='active' AND privacy_disposition='idle' AND version=3)`).Scan(&unrelated); err != nil || unrelated != 4 {
				t.Fatal("another actor, tenant or authorization namespace changed", err)
			}
			caller := authorization.DecisionContext{PolicyRevision: 4, Request: authorization.Request{Tenant: "test-tenant",
				Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "test-admin"}, Action: identity.UserAnonymizeOperation,
				Resource: authorization.Resource{Type: "identity.user", ID: "target-user"}}}
			// Recovery uses a new policy revision and expired original proof. It
			// must not prepare, consume, renew or mutate that historical proof.
			proof.deadline = time.Now().UTC().Add(-time.Hour)
			restarted := compose(4)
			for range 2 {
				recovered, err := restarted.Recover(ctx, spec.Binding, caller)
				if committed {
					if err != nil || !reflect.DeepEqual(recovered, result) {
						t.Fatal("current administrator could not recover the exact original receipt", err)
					}
				} else if recovered.Outcome == identity.CommitOutcomeCommitted || recovered.UserAnonymize != nil {
					t.Fatal("recovery invented a successful admission after rollback", err)
				}
			}
			if !committed {
				return
			}
			if mode == "held-target" {
				proveUserAnonymizeConsumerLock(t, ctx, pool, result, contracts["identity/session"])
				t.Run("apply exact session and Valkey completions independently", func(t *testing.T) {
					proveUserAnonymizeSessionApplication(t, ctx, pool, result, contracts["identity/session"], contracts["identity/session/valkey"], contracts["identity/i18n"])
				})
			}
			allow = false
			var forbidden identity.ForbiddenError
			if got, err := restarted.Recover(ctx, spec.Binding, caller); !errors.As(err, &forbidden) || got.UserAnonymize != nil {
				t.Fatal("historical grant bypassed current policy", err)
			}
			allow = true
			for _, change := range []func(*authorization.DecisionContext){
				func(dc *authorization.DecisionContext) { dc.Request.Tenant = "other-tenant" },
				func(dc *authorization.DecisionContext) { dc.Request.Subject.ID = "other-admin" },
				func(dc *authorization.DecisionContext) { dc.Request.Resource.ID = "other-target" },
				func(dc *authorization.DecisionContext) { dc.Request.Action = "identity.user.delete" },
				func(dc *authorization.DecisionContext) { dc.PolicyRevision = 3 },
			} {
				other := caller.Clone()
				change(&other)
				if got, err := restarted.Recover(ctx, spec.Binding, other); !errors.As(err, &forbidden) || got.UserAnonymize != nil {
					t.Fatal("different current-policy scope disclosed the original receipt", err)
				}
			}
			if prepared != 1 || proof.consumed != 1 || policyCalls < 8 {
				t.Fatal("recovery reused old proof or omitted current authorization")
			}
			var matches int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_cascades c
 JOIN public.identity_test_anonymize_events e ON e.event_id=c.trigger_event_id AND e.cascade_id=c.cascade_id AND e.generation=c.generation
 JOIN public.identity_test_anonymize_audits a ON a.command_id=e.command_id
 WHERE c.cascade_id=$1 AND c.state='pending' AND c.user_id='target-user' AND c.legal_hold AND c.legal_hold_version=9
 AND c.user_version=e.after_version AND c.before_user_version=e.before_version AND c.requested_at=e.occurred_at
 AND c.deadline=e.occurred_at+interval '1 hour' AND c.manifest_fingerprint=$2 AND a.event_id=$3 AND a.succeeded AND a.retention_class='protected'`,
				string(result.UserAnonymize.CascadeID), spec.ConsumerManifestSHA256[:], result.AuditEventID).Scan(&matches); err != nil || matches != 1 {
				t.Fatal("durable requested event, protected audit and pending generation disagree", err)
			}
			rows, err := pool.Raw().Query(ctx, `SELECT ordinal,consumer_id,contract_version,contract_fingerprint
 FROM identity.user_anonymize_consumers WHERE tenant_id='test-tenant' AND cascade_id=$1 AND generation=1 ORDER BY ordinal`, string(result.UserAnonymize.CascadeID))
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			ids, seen := identity.UserAnonymizeConsumers(), 0
			for rows.Next() {
				var ordinal int
				var id string
				var version uint32
				var fingerprint []byte
				if err := rows.Scan(&ordinal, &id, &version, &fingerprint); err != nil {
					t.Fatal(err)
				}
				contract := contracts[id]
				if seen >= len(ids) || ordinal != seen || id != ids[seen] || version != contract.Version || !reflect.DeepEqual(fingerprint, contract.Fingerprint[:]) {
					t.Fatal("original ordered 28-owner manifest was substituted or changed")
				}
				seen++
			}
			if err := rows.Err(); err != nil || seen != 28 {
				t.Fatal("original consumer snapshot was truncated", err)
			}
			rows.Close()
			var effects int
			var stableAuthority bool
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.user_anonymize_cascades)+
 (SELECT count(*) FROM public.identity_test_anonymize_events)+
 (SELECT count(*) FROM public.identity_test_anonymize_audits WHERE succeeded)+
 (SELECT count(*) FROM identity.commands WHERE state='committed'),
 EXISTS(SELECT 1 FROM identity.users WHERE tenant_id='test-tenant' AND user_id='target-user' AND status='suspended'
 AND privacy_disposition='anonymization-pending' AND version=4 AND authority_version=6 AND privacy_epoch=8 AND identifier_version=18 AND credential_version=20)
 AND EXISTS(SELECT 1 FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND policy_namespace='identity-self' AND subject_id='target-user' AND version=7)
 AND (SELECT count(*) FROM public.identity_test_anonymize_leaves WHERE version=2)=2
 AND (SELECT consumed FROM public.identity_test_anonymize_password)`).Scan(&effects, &stableAuthority); err != nil || effects != 4 || !stableAuthority {
				t.Fatal("recovery duplicated admission effects or changed original authority", err)
			}
			if mode == "pending-status" {
				proveUserAnonymizePendingStatus(t, ctx, pool, restarted, spec.Binding, caller, result, contracts, func(v bool) { allow = v })
			}
			if mode == "held-target" {
				t.Run("phone reset request input admission", func(t *testing.T) {
					proveUserAnonymizePhoneResetRequestInputAdmission(t, ctx, pool, result, contracts[passwordOutputConsumer])
				})
				t.Run("password MFA origin", func(t *testing.T) {
					proveUserAnonymizePasswordMFAOrigin(t, ctx, pool, result, contracts[passwordOutputConsumer])
				})
				for _, check := range after {
					check(t, ctx, pool, result, contracts)
				}
			}
		})
	}
}

// proveUserAnonymizeReplayAfterAuthorityErasure erases the target's
// identity-self authority, as the authorization consumer does after admission.
// A same-key replay still answers the committed receipt from its journal; a
// new command against the erased target is refused, and its replay keeps that
// class. The row is restored for the harness's later checks.
func proveUserAnonymizeReplayAfterAuthorityErasure(t *testing.T, ctx context.Context, pool *database.Pool, service *UserAnonymizeService[struct{}], spec identity.UserAnonymizeCommandSpec, command identity.Command, result identity.CommandResult) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND policy_namespace='identity-self' AND subject_id='target-user'`); err != nil {
		t.Fatal(err)
	}
	if again, err := service.Request(ctx, command, struct{}{}); err != nil || !reflect.DeepEqual(again, result) {
		t.Fatal("a same-key replay after authority erasure did not answer the committed receipt", err)
	}
	fresh := spec
	fresh.Binding.CommandID = "AgICAgICAgICAgICAgICAg"
	fresh.ExpectedUserVersion, fresh.ExpectedAuthorityVersion, fresh.ExpectedPrivacyEpoch = 4, 6, 8
	other, err := identity.NewUserAnonymizeCommand(fresh)
	if err != nil {
		t.Fatal(err)
	}
	var forbidden identity.ForbiddenError
	for range 2 {
		if got, err := service.Request(ctx, other, struct{}{}); !errors.As(err, &forbidden) || got.Outcome == identity.CommitOutcomeCommitted || got.UserAnonymize != nil {
			t.Fatal("a new command against an erased authority was not refused", err)
		}
	}
	var denials int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_test_anonymize_audits
 WHERE command_id=$1 AND NOT succeeded AND retention_class='protected'`, string(fresh.Binding.CommandID)).Scan(&denials); err != nil || denials != 1 {
		t.Fatal("the refused new command did not record exactly one protected denial audit", denials, err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO authorization_subject_authorities(tenant_id,policy_namespace,subject_id,version) VALUES('test-tenant','identity-self','target-user',7)`); err != nil {
		t.Fatal(err)
	}
}
