//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func TestImpersonationConfigurableQuorumActivationAndUsePostgres(t *testing.T) {
	for _, withdrawn := range []identity.UserID{"approve-admin", "approve-admin-2", "request-admin", "keyed-retry", "before-commit"} {
		t.Run(string(withdrawn), func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
			history := m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))
			if len(history) != 11 || history[10].Version() != 11 {
				t.Fatal("configurable activation requires its native v11 suffix after v1-v10")
			}
			for _, migration := range history[9:] {
				m24Exec(t, ctx, pool, migration.UpSQL())
			}
			m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('m24-tenant','approve-admin-2','active',1)`)
			secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
			cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
			legacy := writes.base.activation.legacy
			policy := &m24QuorumActivationAuthorization{
				approvals:  &m24DistinctQuorumAuthorization{base: legacy},
				activation: &m24ActivationAuthorization{legacy: legacy},
			}
			cfg.Authorization = policy
			service := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
			requestID := m24Must(identity.NewCommandID())
			grantID := impersonation.GrantID(requestID)
			policy.approvals.grantID = grantID
			request := m24Must(service.PrepareRequest(ctx, RequestInput{
				Authentication: requester, CommandID: requestID, Target: "target-user",
				Scope:    m24Must(impersonation.NewScope([]string{"address.read", "profile.read"})),
				Reason:   m24Must(impersonation.NewReason("private support case request")),
				Duration: 10 * time.Minute, Network: "192.0.2.11",
			}))
			if result := m24Must(service.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("threshold-two request did not commit", result.Outcome)
			}
			assertM24Grant(t, ctx, pool, requestID, "pending_approval", 1, 0)
			assertCannotStart := func(version uint64) {
				t.Helper()
				input := StartInput{Authentication: requester, CommandID: m24Must(identity.NewCommandID()),
					GrantID: grantID, ExpectedVersion: version, Network: "192.0.2.11"}
				before := snapshotM24QuorumState(t, ctx, pool)
				if _, err := service.PrepareStart(ctx, input); err == nil {
					t.Fatal("start prepared before both distinct approvals committed", version)
				}
				if !reflect.DeepEqual(snapshotM24QuorumState(t, ctx, pool), before) {
					t.Fatal("rejected pre-quorum start changed persisted state")
				}
				assertM24CommandEffects(t, ctx, pool, input.CommandID, 0)
				assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
			}
			assertCannotStart(1)
			for index, reviewer := range []Authentication{firstReviewer, secondReviewer} {
				input := ApproveInput{Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()),
					GrantID: grantID, ExpectedVersion: uint64(index + 1),
					Reason: m24Must(impersonation.NewReason("private distinct administrator approval")), Network: "192.0.2.12"}
				prepared := m24Must(service.PrepareApproval(ctx, input))
				if result := m24Must(service.Execute(ctx, prepared)); result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("distinct reviewer did not commit its exact approval", index, result.Outcome)
				}
				assertM24CommandEffects(t, ctx, pool, input.CommandID, 1)
				assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
				if index == 0 {
					assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
					assertCannotStart(2)
				}
			}
			assertM24Grant(t, ctx, pool, requestID, "approved", 3, 2)
			var prematureActivations int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_impersonation.active_grants`).Scan(&prematureActivations); err != nil || prematureActivations != 0 {
				t.Fatal("approval completion created active derived authority before start", prematureActivations, err)
			}
			var reviewerAuthorities int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM authorization_subject_authorities
 WHERE tenant_id='m24-tenant' AND policy_namespace='m24-admins'
 AND subject_id IN ('approve-admin','approve-admin-2') AND version=1`).Scan(&reviewerAuthorities); err != nil || reviewerAuthorities != 2 {
				t.Fatal("reviewers did not retain independently current authority epochs", reviewerAuthorities, err)
			}
			if withdrawn == "keyed-retry" {
				proveM24ConfigurableKeyedStart(t, ctx, pool, cfg, activation, service, requester, grantID, policy)
				return
			}

			startInput := StartInput{Authentication: requester, CommandID: m24Must(identity.NewCommandID()),
				GrantID: grantID, ExpectedVersion: 3, Network: "192.0.2.11"}
			preparedStart := m24Must(service.PrepareStart(ctx, startInput))
			binding := m24Must(preparedStart.Binding())
			legacy.recovery[string(startInput.CommandID)] = binding
			if withdrawn == "before-commit" {
				m24Exec(t, ctx, pool, `UPDATE authorization_subject_authorities SET version=version+1
 WHERE tenant_id='m24-tenant' AND policy_namespace='m24-admins' AND subject_id='approve-admin'`)
				failed, err := service.ExecuteStoppableStart(ctx, preparedStart)
				if err == nil || failed.Receipt.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("native Work started the grant after an earlier reviewer's epoch changed")
				}
				assertM24KeyedStartNoSecrets(t, failed)
				var activeCount int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_impersonation.active_grants`).Scan(&activeCount); err != nil || activeCount != 0 {
					t.Fatal("rejected Start left active derived authority", err)
				}
				assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
				return
			}
			activated := m24Must(service.ExecuteStoppableStart(ctx, preparedStart))
			if activated.Receipt.Outcome != identity.CommitOutcomeCommitted || activated.Receipt.Binding != binding ||
				activated.Receipt.Feature == nil || activated.Receipt.Feature.BeforeVersion != 3 || activated.Receipt.Feature.AfterVersion != 4 {
				t.Fatal("threshold-two activation did not commit approved v3 as active v4 exactly once", activated.Receipt.Outcome)
			}
			bearer := m24Must(activated.Credential.Reveal())
			if _, err := activated.Credential.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
				t.Fatal("fresh activation disclosed its derived credential twice", err)
			}
			stopCSRF := m24Must(activated.StopCSRF.Reveal())
			if _, err := session.ParseCSRFToken(stopCSRF); err != nil {
				t.Fatal("fresh stoppable activation did not transfer a valid stop synchronizer", err)
			}
			if _, err := activated.StopCSRF.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
				t.Fatal("fresh activation disclosed its stop synchronizer twice", err)
			}
			replayed := m24Must(service.ExecuteStoppableStart(ctx, preparedStart))
			if !reflect.DeepEqual(replayed.Receipt, activated.Receipt) {
				t.Fatal("activation replay replaced its exact original receipt")
			}
			if _, err := replayed.Credential.Reveal(); err == nil {
				t.Fatal("activation replay minted or redelivered a derived credential")
			}
			if _, err := replayed.StopCSRF.Reveal(); err == nil {
				t.Fatal("activation replay minted or redelivered a stop synchronizer")
			}
			assertM24CommandEffects(t, ctx, pool, startInput.CommandID, 1)
			assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
			var state, parent string
			var version, parentVersion, activeCount int
			var startedAt, expiresAt time.Time
			var storedScope []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT state,version,parent_id,parent_version::integer,scope,started_at,expires_at,
 (SELECT count(*) FROM identity_impersonation.active_grants)
 FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`,
				string(requester.Tenant), string(grantID)).Scan(&state, &version, &parent, &parentVersion, &storedScope, &startedAt, &expiresAt, &activeCount); err != nil {
				t.Fatal("read exact active quorum lineage", err)
			}
			var scope []string
			if json.Unmarshal(storedScope, &scope) != nil || state != "active" || version != 4 || activeCount != 1 ||
				parent != "session-request-admin" || parentVersion != 1 || !slices.Equal(scope, []string{"address.read", "profile.read"}) ||
				!expiresAt.After(startedAt) || expiresAt.Sub(startedAt) > 10*time.Minute {
				t.Fatal("active quorum lost its bounded scope, exact original parent or single active v4 lineage")
			}
			observed := m24Must(service.Quorum(ctx, QuorumInput{Tenant: firstReviewer.Tenant, Bearer: firstReviewer.Bearer, GrantID: grantID}))
			if observed.Status != impersonation.StatusActive || observed.RequiredApprovals != 2 || len(observed.Approvals) != 2 {
				t.Fatal("quorum inspection lost the active status or its two safe decisions")
			}
			original := m24Must(observeConfigurableGrant(ctx, pool, requester.Tenant, grantID))
			disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Allow, Revision: authorization.Revision(cfg.Policy.Version())}}
			private := m24Must(NewPrivateStartResultService(service, disclosure))
			beforePrivate := m24KeyedStartEffects(t, ctx, pool)
			typed, typedReceipt, err := private.Recover(ctx, requester, binding)
			if err != nil || !reflect.DeepEqual(typedReceipt, activated.Receipt) || typed.Grant.ID() != grantID || typed.Grant.Status() != impersonation.StatusActive || typed.Grant.Version() != 4 ||
				typed.Grant.Request().Digest() != original.digest || !typed.Grant.RequestedAt().Equal(original.requestedAt) || !typed.Grant.ExpiresAt().Equal(original.expiresAt) || len(typed.Grant.Approvals()) != 2 {
				t.Fatal("private configurable Start recovery changed the exact receipt, active v4 intent or original approval deadline", err)
			}
			reviewers := []identity.UserID{"approve-admin", "approve-admin-2"}
			for index, approval := range typed.Grant.Approvals() {
				if approval.GrantID() != grantID || approval.RequestVersion() != uint64(index+1) || approval.RequestDigest() != original.digest ||
					approval.Approver().User() != reviewers[index] || approval.Approver().User() != observed.Approvals[index].ApproverID || !approval.At().Equal(observed.Approvals[index].DecidedAt) {
					t.Fatal("private configurable Start recovery lost actual retained reviewer order or decision metadata", index)
				}
			}
			wantSession := impersonation.ActiveBindings{
				GrantID: grantID, GrantVersion: 4, TenantID: requester.Tenant, ActorID: "request-admin", TargetID: "target-user", TargetVersion: 1,
				Scope: m24Must(impersonation.NewScope(scope)), Policy: cfg.Policy, StartedAt: startedAt.UTC(), ExpiresAt: expiresAt.UTC(),
				ParentSessionID: parent, ParentSessionVersion: uint64(parentVersion),
			}
			if !reflect.DeepEqual(typed.Session.Bindings(), wantSession) || len(disclosure.calls) != 1 || disclosure.calls[0].Request.Action != "identity.impersonation.start-result-private" {
				t.Fatal("private configurable Start recovery changed issued child metadata or skipped distinct disclosure authorization")
			}
			if m24KeyedStartEffects(t, ctx, pool) != beforePrivate {
				t.Fatal("private configurable Start recovery repeated durable effects or child credential issuance")
			}
			useInput := UseInput{Tenant: requester.Tenant, Bearer: bearer, Permission: "profile.read"}
			policy.activation.useSubjects = nil
			used := m24Must(service.ValidateUse(ctx, useInput))
			if used.TenantID != requester.Tenant || used.ActorID != "request-admin" || used.TargetID != "target-user" ||
				used.GrantID != grantID || used.GrantVersion != 4 || used.Permission != "profile.read" ||
				!used.StartedAt.Equal(startedAt) || !used.ExpiresAt.Equal(expiresAt) {
				t.Fatal("derived use lost the exact quorum grant, actor, target or active lifetime")
			}
			if !slices.Contains(policy.activation.useSubjects, authorization.SubjectID("request-admin")) ||
				!slices.Contains(policy.activation.useSubjects, authorization.SubjectID("target-user")) {
				t.Fatal("derived use did not require both current actor and target permission")
			}
			unlisted := useInput
			unlisted.Permission = "profile.delete"
			if _, err := service.ValidateUse(ctx, unlisted); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("derived quorum credential escaped its approved application scope", err)
			}
			for _, denied := range []authorization.SubjectID{"approve-admin", "approve-admin-2"} {
				policy.deniedReviewer = denied
				if _, err := service.ValidateUse(ctx, useInput); !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("derived use ignored one reviewer's current explicit policy denial", denied, err)
				}
				policy.deniedReviewer = ""
				if _, err := service.ValidateUse(ctx, useInput); err != nil {
					t.Fatal("restored reviewer policy did not permit otherwise-current quorum use", err)
				}
			}
			m24Exec(t, ctx, pool, `UPDATE authorization_subject_authorities SET version=version+1
 WHERE tenant_id='m24-tenant' AND policy_namespace='m24-admins' AND subject_id=$1`, string(withdrawn))
			if withdrawn != "request-admin" {
				other := "approve-admin"
				if withdrawn == identity.UserID(other) {
					other = "approve-admin-2"
				}
				var unaffectedEpoch int
				if err := pool.Raw().QueryRow(ctx, `SELECT version::integer FROM authorization_subject_authorities
 WHERE tenant_id='m24-tenant' AND policy_namespace='m24-admins' AND subject_id=$1`, other).Scan(&unaffectedEpoch); err != nil || unaffectedEpoch != 1 {
					t.Fatal("withdrawal also invalidated the other reviewer's independent epoch", unaffectedEpoch, err)
				}
			}
			if _, err := service.ValidateUse(ctx, useInput); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("derived use survived reviewer or original-parent authority withdrawal", withdrawn, err)
			}
			assertM24CommandEffects(t, ctx, pool, startInput.CommandID, 1)
			assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
		})
	}
}

type m24QuorumActivationAuthorization struct {
	approvals      *m24DistinctQuorumAuthorization
	activation     *m24ActivationAuthorization
	deniedReviewer authorization.SubjectID
	keyed          *m24KeyedStartAuthorization
}

func (p *m24QuorumActivationAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if p.keyed != nil && caller.Request.Resource.Type == "identity.request-admission" {
		return p.keyed.Decide(ctx, caller)
	}
	if caller.Request.Action == approveAction {
		if caller.Request.Subject.ID == p.deniedReviewer {
			return authorization.Decision{Outcome: authorization.Deny, Revision: p.approvals.base.revision}, nil
		}
		return p.approvals.Decide(ctx, caller)
	}
	if caller.Request.Action == quorumAction {
		return p.approvals.Decide(ctx, caller)
	}
	return p.activation.Decide(ctx, caller)
}

func proveM24ConfigurableKeyedStart(t *testing.T, ctx context.Context, pool *database.Pool, cfg Config, activation ActivationConfig, service *Service, requester Authentication, grant impersonation.GrantID, policy *m24QuorumActivationAuthorization) {
	t.Helper()
	for _, step := range m24Must((kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 40}, Version: 41,
	}).Load(ctx)) {
		if step.Version() >= 40 {
			m24Exec(t, ctx, pool, step.UpSQL())
		}
	}
	policy.keyed = &m24KeyedStartAuthorization{activation: policy.activation}
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-start", [32]byte{91}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedStartCustody{ConfigurationID: "m24-configurable-start", ActiveKey: "m24-start-v1",
		Keys: map[string][]byte{"m24-start-v1": bytes.Repeat([]byte{92}, 32)}}
	start := m24Must(NewKeyedStartService(service, keys, custody))
	input := KeyedStartInput{Authentication: requester, GrantID: grant, ExpectedVersion: 3, Network: "192.0.2.11",
		Key: m24Must(identity.NewIdempotencyKey([]byte("m24-positive-quorum-original-start")))}
	quotaCalls := 0
	admit := func(bounded context.Context, actor identity.UserID) error {
		quotaCalls++
		if _, ok := bounded.Deadline(); !ok || actor != "request-admin" || policy.activation.startChecks == 0 || policy.keyed.admissionChecks != 0 {
			t.Fatal("configurable Start quota ran before original actor and exact stored scope authorization or after key admission")
		}
		return nil
	}
	policy.activation.startChecks, policy.keyed.admissionChecks = 0, 0
	issued, err := start.StartWithAdmission(ctx, input, admit)
	if err != nil || issued.Receipt.Outcome != identity.CommitOutcomeCommitted || issued.Receipt.Feature == nil ||
		issued.Receipt.Feature.BeforeVersion != 3 || issued.Receipt.Feature.AfterVersion != 4 || quotaCalls != 1 {
		t.Fatal("keyed configurable Start did not commit the exact confirmed version", err)
	}
	if _, err := issued.Credential.Reveal(); err != nil {
		t.Fatal("first keyed configurable Start did not disclose the original credential")
	}
	if _, err := issued.StopCSRF.Reveal(); err != nil {
		t.Fatal("first keyed configurable Start did not disclose the stop synchronizer")
	}
	policy.activation.legacy.recovery[string(issued.Receipt.Binding.CommandID)] = issued.Receipt.Binding
	restarted := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	resumed := m24Must(NewKeyedStartService(restarted, keys, custody))
	before := m24KeyedStartEffects(t, ctx, pool)
	quotaCalls, policy.activation.startChecks, policy.keyed.admissionChecks = 0, 0, 0
	replayed, err := resumed.StartWithAdmission(ctx, input, admit)
	if err != nil || !reflect.DeepEqual(replayed.Receipt, issued.Receipt) || quotaCalls != 1 {
		t.Fatal("keyed configurable Start did not recover the original receipt after restart", err)
	}
	assertM24KeyedStartNoSecrets(t, replayed)
	if m24KeyedStartEffects(t, ctx, pool) != before {
		t.Fatal("keyed configurable Start repeated a durable effect")
	}
}

func assertM24QuorumActivationNoSessionIssuance(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var sessions, families, issuances int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),
 (SELECT count(*) FROM session_store.families),(SELECT count(*) FROM session_store.session_issuances)`).Scan(&sessions, &families, &issuances); err != nil || sessions != 3 || families != 3 || issuances != 0 {
		t.Fatal("quorum or derived activation issued an ordinary session or changed the three administrator sessions", sessions, families, issuances, err)
	}
}
