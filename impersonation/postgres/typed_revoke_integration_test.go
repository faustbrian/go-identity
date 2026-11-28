//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

func TestImpersonationPrivateRevokeResultRetainsCommittedHistoryPostgres(t *testing.T) {
	for _, state := range []string{"pending", "active"} {
		t.Run(state, func(t *testing.T) {
			ctx, pool := newImpersonationStorageDatabase(t)
			_, cfg, requester, administrator := newM24ServiceFixture(t, ctx, pool)
			for _, migration := range m24Must((RevocationMigrationSource{}).Load(ctx))[1:] {
				m24Exec(t, ctx, pool, migration.UpSQL())
			}
			policy := &m24RevocationAuthorization{activation: &m24ActivationAuthorization{legacy: cfg.Authorization.(*m24Authorization)}}
			cfg.Authorization = policy
			activation := ActivationConfig{LookupKey: m24Must(session.NewDigestKey(7, bytes.Repeat([]byte{71}, 32)))}
			native := m24Must(NewServiceWithRevocation(pool, cfg, activation))
			requestID := m24Must(identity.NewCommandID())
			grantID := impersonation.GrantID(requestID)
			policy.grantID = string(grantID)
			requestInput := RequestInput{
				Authentication: requester, CommandID: requestID, Target: "target-user",
				Scope:  m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
				Reason: m24Must(impersonation.NewReason("private support case request")), Duration: 10 * time.Minute, Network: "192.0.2.11",
			}
			request := m24Must(native.PrepareRequest(ctx, requestInput))
			if result := m24Must(native.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("original typed-revoke request did not commit")
			}
			var requestedAt, approvalDeadline time.Time
			if err := pool.Raw().QueryRow(ctx, `SELECT requested_at,expires_at FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&requestedAt, &approvalDeadline); err != nil {
				t.Fatal("read immutable original request timestamps", err)
			}
			originalRequest := m24Must(impersonation.NewRequest(impersonation.RequestInput{
				Tenant: requester.Tenant, Actor: m24Must(impersonation.NewActor(requester.Tenant, "request-admin")),
				Target: m24Must(impersonation.NewTarget(requester.Tenant, requestInput.Target, 1)), Scope: requestInput.Scope,
				Reason: requestInput.Reason, Duration: requestInput.Duration, Policy: cfg.Policy,
			}))
			original := m24Must(impersonation.NewPendingGrant(grantID, originalRequest, requestedAt))
			beforeVersion := uint64(1)
			var use UseInput
			var activeExpiry time.Time
			if state == "active" {
				approvalReason := m24Must(impersonation.NewReason("private distinct administrator approval"))
				approval := m24Must(native.PrepareApproval(ctx, ApproveInput{
					Authentication: administrator, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
					ExpectedVersion: 1, Reason: approvalReason, Network: "192.0.2.12",
				}))
				if result := m24Must(native.Execute(ctx, approval)); result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("original typed-revoke independent approval did not commit")
				}
				var decidedAt time.Time
				if err := pool.Raw().QueryRow(ctx, `SELECT decided_at FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&decidedAt); err != nil {
					t.Fatal("read original independent decision timestamp", err)
				}
				var err error
				original, _, err = impersonation.Approve(original, impersonation.ApprovalInput{
					GrantID: grantID, ExpectedVersion: 1, Request: originalRequest,
					Approver: m24Must(impersonation.NewActor(requester.Tenant, "approve-admin")), Reason: approvalReason, At: decidedAt,
				})
				if err != nil {
					t.Fatal("construct original independent approval oracle", err)
				}
				start := m24Must(native.PrepareStart(ctx, StartInput{
					Authentication: requester, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: 2, Network: "192.0.2.11",
				}))
				active := m24Must(native.ExecuteStart(ctx, start))
				if active.Receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("original typed-revoke activation did not commit")
				}
				use = UseInput{Tenant: requester.Tenant, Bearer: m24Must(active.Credential.Reveal()), Permission: "profile.read"}
				if _, err := native.ValidateUse(ctx, use); err != nil {
					t.Fatal("actual active credential did not authorize before typed revocation", err)
				}
				if err := pool.Raw().QueryRow(ctx, `SELECT expires_at FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`, string(requester.Tenant), string(grantID)).Scan(&activeExpiry); err != nil || activeExpiry.Equal(approvalDeadline) {
					t.Fatal("fixture failed to distinguish active expiry from the original approval deadline", err)
				}
				beforeVersion = 3
			}
			revoke := m24Must(native.PrepareRevoke(ctx, RevokeInput{
				Authentication: administrator, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID, ExpectedVersion: beforeVersion,
				Reason: m24Must(impersonation.NewReason("private separate administrator revocation")), Network: "192.0.2.12",
			}))
			binding := m24Must(revoke.Binding())
			policy.activation.legacy.recovery[string(binding.CommandID)] = binding
			disclosure := &m24TypedRevokeDisclosure{t: t, binding: binding, revision: cfg.Policy.Version(), approved: state == "active"}
			private := m24Must(NewPrivateRevokeResultService(native, disclosure))
			hidden, receipt, err := private.Execute(ctx, revoke)
			if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.RevokeResult{}) || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Binding != binding || receipt.Feature == nil || receipt.Feature.BeforeVersion != beforeVersion || receipt.Feature.AfterVersion != beforeVersion+1 || disclosure.calls != 1 {
				t.Fatal("post-commit private denial lost the exact committed revoke receipt or disclosed historical grant", err)
			}
			if recovered := m24Must(native.Recover(ctx, administrator, binding)); !reflect.DeepEqual(recovered, receipt) {
				t.Fatal("private denial replaced the native committed outcome")
			}
			if state == "active" {
				if _, err := native.ValidateUse(ctx, use); !errors.Is(err, identity.ForbiddenError{}) {
					t.Fatal("private disclosure denial undid real child revocation", err)
				}
			}
			snapshot := func() []string {
				t.Helper()
				tables := []string{"identity_impersonation.grants", "identity_impersonation.approvals", "identity_impersonation.active_grants", "identity_impersonation.revocations", "session_store.sessions", "session_store.families", "session_store.session_issuances", "identity.identity_command_id_claims", "identity.commands", "audit.identity_command_bindings", "audit.records", "public.identity_outbox_bindings", "public.outbox_messages", "m24_risk.counter_windows", "m24_risk.counter_aliases", "m24_risk.counter_charges", "m24_risk.counter_snapshots"}
				state := make([]string, len(tables))
				for i, table := range tables {
					if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+table+` r`).Scan(&state[i]); err != nil {
						t.Fatal("observe committed typed-revoke effects", table, err)
					}
				}
				return state
			}
			committed := snapshot()
			disclosure.allow = true
			assertHistory := func(result impersonation.RevokeResult, observed identity.CommandResult, err error) {
				t.Helper()
				grant := result.Grant
				if err != nil || !reflect.DeepEqual(observed, receipt) || grant.ID() != grantID || grant.Status() != impersonation.StatusRevoked || grant.Version() != beforeVersion+1 || !reflect.DeepEqual(grant.Request(), original.Request()) || !grant.RequestedAt().Equal(requestedAt) || !grant.ExpiresAt().Equal(approvalDeadline) || !reflect.DeepEqual(grant.Approvals(), original.Approvals()) {
					t.Fatal("private typed revoke recovery lost original terminal version, intent, decisions or approval deadline", err)
				}
				if state == "pending" && len(grant.Approvals()) != 0 || state == "active" && (len(grant.Approvals()) != 1 || grant.ExpiresAt().Equal(activeExpiry)) {
					t.Fatal("typed result confused pending history with prior active authority")
				}
			}
			assertHistory(private.Execute(ctx, revoke))
			assertHistory(private.Recover(ctx, administrator, binding))
			policy.activation.legacy.revision++
			cfg.Policy = m24Must(impersonation.NewPolicy(cfg.Policy.ID(), cfg.Policy.Version()+1))
			disclosure.revision = cfg.Policy.Version()
			restartedNative := m24Must(NewServiceWithRevocation(pool, cfg, activation))
			restarted := m24Must(NewPrivateRevokeResultService(restartedNative, disclosure))
			assertHistory(restarted.Recover(ctx, administrator, binding))
			for _, denial := range []string{"actor", "csrf", "private-policy"} {
				auth := administrator
				switch denial {
				case "actor":
					auth = requester
				case "csrf":
					auth.CSRF = requester.CSRF
				case "private-policy":
					disclosure.allow = false
				}
				denied, deniedReceipt, err := restarted.Recover(ctx, auth, binding)
				disclosure.allow = true
				if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, impersonation.RevokeResult{}) {
					t.Fatal("typed revoke recovery disclosed history without exact original actor, CSRF or private authority", denial, err)
				}
				if denial == "private-policy" && !reflect.DeepEqual(deniedReceipt, receipt) {
					t.Fatal("private-only recovery denial hid or replaced the committed native receipt")
				}
			}
			if !reflect.DeepEqual(snapshot(), committed) {
				t.Fatal("typed revoke replay, restart or denied disclosure repeated effects or rewrote history")
			}
			assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
			assertM24NoSessionIssuance(t, ctx, pool)
			var before, after, decisions int
			if err := pool.Raw().QueryRow(ctx, `SELECT r.before_version,r.after_version,(SELECT count(*) FROM identity_impersonation.approvals a WHERE a.tenant_id=r.tenant_id AND a.grant_id=r.grant_id) FROM identity_impersonation.revocations r WHERE tenant_id=$1 AND grant_id=$2`, string(binding.TenantID), binding.RecordID).Scan(&before, &after, &decisions); err != nil || before != int(beforeVersion) || after != int(beforeVersion+1) || decisions != len(original.Approvals()) {
				t.Fatal("typed revoke terminal storage lost the exact pending or active history", err)
			}
		})
	}
}

type m24TypedRevokeDisclosure struct {
	t        *testing.T
	binding  identity.CommandBinding
	revision uint64
	approved bool
	allow    bool
	calls    int
}

func (p *m24TypedRevokeDisclosure) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	p.t.Helper()
	p.calls++
	attributes := authorization.Attributes{
		"impersonation.grant-id":     authorization.StringValue(p.binding.RecordID),
		"identity.command.id":        authorization.StringValue(string(p.binding.CommandID)),
		"impersonation.requester-id": authorization.StringValue("request-admin"),
		scopeAttribute:               authorization.StringSetValue([]string{"request.reason"}),
	}
	if p.approved {
		attributes[scopeAttribute] = authorization.StringSetValue([]string{"request.reason", "approval.reason"})
		attributes["impersonation.reviewers"] = authorization.StringSetValue([]string{"01:approve-admin"})
	}
	r := caller.Request
	if caller.Validate() != nil || caller.PolicyRevision != authorization.Revision(p.revision) || caller.CorrelationID != p.binding.CorrelationID || r.Action != "identity.impersonation.revoke-result-private" || r.Tenant != authorization.TenantID(p.binding.TenantID) || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != authorization.SubjectID(p.binding.ActorID) || r.Resource.Type != "identity.user" || r.Resource.ID != authorization.ResourceID(p.binding.UserID) || !reflect.DeepEqual(r.Attributes, attributes) || r.Environment.Time.IsZero() || r.Environment.Time.Location() != time.UTC {
		p.t.Error("private-result policy lost exact current revoker, target, grant, command or historical participants, or received private reason contents")
		return authorization.Decision{Outcome: authorization.Deny, Revision: authorization.Revision(p.revision)}, nil
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if p.allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: authorization.Revision(p.revision)}, nil
}
