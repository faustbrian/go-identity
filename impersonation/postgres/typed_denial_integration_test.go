//go:build integration

package impersonationpostgres

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func TestImpersonationPrivateDenyResultRetainsCommittedHistoryPostgres(t *testing.T) {
	for _, partial := range []bool{false, true} {
		name := "fixed-one-pending"
		if partial {
			name = "configurable-two-of-three"
		}
		t.Run(name, func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			native, _, cfg, writes, requester, reviewer, activation := newM24DenialFixture(t, ctx, pool)
			var quorum *m24QuorumDenialAuthorization
			var secondReviewer Authentication
			if partial {
				for _, migration := range m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))[9:] {
					applyRevocationMigration(t, ctx, pool, migration.UpSQL())
				}
				m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','approve-admin-2','active',1)`)
				secondReviewer = seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
				cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum(cfg.Policy.ID(), cfg.Policy.Version(), 3))
				quorum = &m24QuorumDenialAuthorization{approvals: &m24DistinctQuorumAuthorization{base: writes.base.activation.legacy}, denial: writes}
				cfg.Authorization = quorum
				native = m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
			}
			grantID := requestM24DenialGrant(t, ctx, native, writes, requester)
			var requestedAt, deadline time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT requested_at,expires_at FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&requestedAt, &deadline); err != nil {
				t.Fatal("read original denial intent lifetime", err)
			}
			originalRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
				Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
				Target: m24Must(impersonation.NewTarget(requester.Tenant, "target-user", 1)),
				Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
				Reason: m24Must(impersonation.NewReason("private support case request")), Duration: 10 * time.Minute, Policy: cfg.Policy,
			}))
			original := m24Must(impersonation.NewPendingGrant(grantID, originalRequest, requestedAt))
			if partial {
				quorum.approvals.grantID = grantID
				for i, actor := range []Authentication{reviewer, secondReviewer} {
					actorID := identity.UserID("approve-admin")
					if i == 1 {
						actorID = "approve-admin-2"
					}
					reason := m24Must(impersonation.NewReason(fmt.Sprintf("private retained partial review %d", i+1)))
					prepared := m24Must(native.PrepareApproval(ctx, ApproveInput{
						Authentication: actor, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
						ExpectedVersion: uint64(i + 1), Reason: reason, Network: "192.0.2.12",
					}))
					if result := m24Must(native.Execute(ctx, prepared)); result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.AfterVersion != uint64(i+2) {
						t.Fatal("real independent decision did not retain the original partial quorum")
					}
					var decidedAt time.Time
					if err := pool.Raw().QueryRow(ctx, `SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2 AND approver_id=$3`, string(requester.Tenant), string(grantID), string(actorID)).Scan(&decidedAt); err != nil {
						t.Fatal("read original ordered decision timestamp", err)
					}
					var err error
					original, _, err = impersonation.Approve(original, impersonation.ApprovalInput{
						GrantID: grantID, ExpectedVersion: uint64(i + 1), Request: originalRequest,
						Approver: m24Must(impersonation.NewActor(requester.Tenant, actorID)), Reason: reason, At: decidedAt,
					})
					if err != nil {
						t.Fatal("construct original partial approval oracle", err)
					}
				}
			}
			beforeVersion := original.Version()
			prepared := m24Must(native.PrepareDenial(ctx, DenyInput{
				Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: beforeVersion,
				Reason: m24Must(impersonation.NewReason("private distinct administrator denial")), Network: "192.0.2.12",
			}))
			binding := m24Must(prepared.Binding())
			writes.base.activation.legacy.recovery[string(binding.CommandID)] = binding
			disclosure := &privateRevokeTestAuthorizer{decision: authorization.Decision{Outcome: authorization.Deny, Revision: authorization.Revision(cfg.Policy.Version())}}
			private := m24Must(NewPrivateDenyResultService(native, disclosure))
			hidden, receipt, err := private.Execute(ctx, prepared)
			if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.DenyResult{}) || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding != binding || receipt.Feature == nil || receipt.Feature.BeforeVersion != beforeVersion || receipt.Feature.AfterVersion != beforeVersion+1 || len(disclosure.calls) != 1 {
				t.Fatal("private denial withheld the committed receipt or disclosed the historical grant", err)
			}
			if recovered := m24Must(native.Recover(ctx, reviewer, binding)); !reflect.DeepEqual(recovered, receipt) {
				t.Fatal("private disclosure denial replaced the real terminal denial receipt")
			}
			assertDisclosure := func() {
				t.Helper()
				caller := disclosure.calls[len(disclosure.calls)-1]
				attributes := authorization.Attributes{
					"impersonation.grant-id":     authorization.StringValue(binding.RecordID),
					"identity.command.id":        authorization.StringValue(string(binding.CommandID)),
					"impersonation.requester-id": authorization.StringValue("request-admin"),
					scopeAttribute:               authorization.StringSetValue([]string{"request.reason"}),
				}
				if partial {
					attributes[scopeAttribute] = authorization.StringSetValue([]string{"request.reason", "approval.reason"})
					attributes["impersonation.reviewers"] = authorization.StringSetValue([]string{"01:approve-admin", "02:approve-admin-2"})
				}
				r := caller.Request
				if caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(cfg.Policy.Version()) || caller.CorrelationID != binding.CorrelationID || r.Action != "identity.impersonation.deny-result-private" || r.Tenant != authorization.TenantID(binding.TenantID) || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != authorization.SubjectID(binding.ActorID) || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(binding.UserID) || !reflect.DeepEqual(r.Attributes, attributes) || r.Environment.Time.IsZero() || r.Environment.Time.Location() != time.UTC {
					t.Fatal("private denial policy lost exact current denier, target, command or historical participants, or received private reason contents")
				}
			}
			assertDisclosure()
			snapshot := func() []string {
				t.Helper()
				tables := []string{"identity_impersonation.grants", "identity_impersonation.approvals", "identity_impersonation.active_grants", "identity_impersonation.denials", "identity_impersonation.revocations", "identity_impersonation.stop_proofs", "identity_impersonation.stops", "session_store.sessions", "session_store.families", "session_store.session_issuances", "identity.identity_command_id_claims", "identity.commands", "audit.identity_command_bindings", "audit.records", "public.identity_outbox_bindings", "public.outbox_messages", "m24_risk.counter_windows", "m24_risk.counter_aliases", "m24_risk.counter_charges", "m24_risk.counter_snapshots"}
				state := make([]string, len(tables))
				for i, table := range tables {
					if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+table+` r`).Scan(&state[i]); err != nil {
						t.Fatal("observe committed typed-denial effects", table, err)
					}
				}
				return state
			}
			committed := snapshot()
			disclosure.decision.Outcome = authorization.Allow
			assertHistory := func(result impersonation.DenyResult, observed identity.CommandResult, err error) {
				t.Helper()
				grant := result.Grant
				if err != nil || !reflect.DeepEqual(observed, receipt) || grant.ID() != grantID || grant.Status() != impersonation.StatusDenied || grant.Version() != beforeVersion+1 || !reflect.DeepEqual(grant.Request(), original.Request()) || !grant.RequestedAt().Equal(requestedAt) || !grant.ExpiresAt().Equal(deadline) || !reflect.DeepEqual(grant.Approvals(), original.Approvals()) {
					t.Fatal("typed Deny lost exact terminal version, original private intent, ordered decisions or unchanged deadline", err)
				}
				assertDisclosure()
			}
			assertHistory(private.Execute(ctx, prepared))
			assertHistory(private.Recover(ctx, reviewer, binding))
			writes.base.activation.legacy.revision++
			cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum(cfg.Policy.ID(), cfg.Policy.Version()+1, cfg.Policy.RequiredApprovals()))
			disclosure.decision.Revision = authorization.Revision(cfg.Policy.Version())
			var restartedNative *Service
			if partial {
				restartedNative = m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
			} else {
				restartedNative = m24Must(NewServiceWithDenial(pool, cfg, activation))
			}
			restarted := m24Must(NewPrivateDenyResultService(restartedNative, disclosure))
			assertHistory(restarted.Recover(ctx, reviewer, binding))
			for _, denial := range []string{"actor", "csrf", "named-deny", "private-policy"} {
				auth := reviewer
				switch denial {
				case "actor":
					auth = requester
				case "csrf":
					auth.CSRF = requester.CSRF
				case "named-deny":
					writes.deny = true
				case "private-policy":
					disclosure.decision.Outcome = authorization.Deny
				}
				calls := len(disclosure.calls)
				denied, deniedReceipt, err := restarted.Recover(ctx, auth, binding)
				writes.deny, disclosure.decision.Outcome = false, authorization.Allow
				if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.DenyResult{}) {
					t.Fatal("typed denial disclosed original private history without exact actor, CSRF, current named-deny or disclosure authority", denial, err)
				}
				if (denial == "private-policy" || denial == "named-deny") && !reflect.DeepEqual(deniedReceipt, receipt) || (denial == "actor" || denial == "csrf") && len(disclosure.calls) != calls {
					t.Fatal("denial changed the committed receipt or missing original actor custody reached private disclosure", denial)
				}
			}
			if !reflect.DeepEqual(snapshot(), committed) {
				t.Fatal("typed Deny replay, restart or rejected disclosure changed exact native effects")
			}
			assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
			if partial {
				assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
			} else {
				assertM24NoSessionIssuance(t, ctx, pool)
			}
			var before, after, active int
			if err := pool.Raw().QueryRow(ctx, `SELECT d.before_version,d.after_version,(SELECT count(*) FROM identity_impersonation.active_grants a WHERE a.tenant_id=d.tenant_id AND a.grant_id=d.grant_id) FROM identity_impersonation.denials d WHERE tenant_id=$1 AND grant_id=$2`, string(binding.TenantID), binding.RecordID).Scan(&before, &after, &active); err != nil || before != int(beforeVersion) || after != int(beforeVersion+1) || active != 0 {
				t.Fatal("typed denial did not retain its exact terminal marker without child authority", err)
			}
		})
	}
}
