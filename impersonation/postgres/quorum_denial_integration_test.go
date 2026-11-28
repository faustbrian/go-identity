//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

func TestImpersonationConfigurableQuorumPartialDenialPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, reviewer, activation := newM24DenialFixture(t, ctx, pool)
	history := m24Must((ConfigurableQuorumLifecycleMigrationSource{}).Load(ctx))
	for _, migration := range history[9:] {
		applyRevocationMigration(t, ctx, pool, migration.UpSQL())
	}
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','approve-admin-2','active',1)`)
	secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
	policy := &m24QuorumDenialAuthorization{approvals: &m24DistinctQuorumAuthorization{base: writes.base.activation.legacy}, denial: writes}
	cfg.Authorization = policy
	service := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	grantID := requestM24DenialGrant(t, ctx, service, writes, requester)
	policy.approvals.grantID = grantID
	firstInput := ApproveInput{Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
		ExpectedVersion: 1, Reason: m24Must(impersonation.NewReason("private first quorum review")), Network: "192.0.2.12"}
	first := m24Must(service.PrepareApproval(ctx, firstInput))
	if result := m24Must(service.Execute(ctx, first)); result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("first review did not retain a partial pending version two")
	}
	assertM24Grant(t, ctx, pool, identity.CommandID(grantID), "pending_approval", 2, 1)
	nextInput := ApproveInput{Authentication: secondReviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
		ExpectedVersion: 2, Reason: m24Must(impersonation.NewReason("private prepared quorum completion")), Network: "192.0.2.12"}
	next := m24Must(service.PrepareApproval(ctx, nextInput))
	var originalRequest, originalApproval string
	const custodySQL = `SELECT to_jsonb(g)::text,
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY request_version)::text FROM identity_impersonation.approvals a WHERE a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id)
 FROM identity_impersonation.grants g WHERE tenant_id=$1 AND grant_id=$2`
	if err := pool.Raw().QueryRow(ctx, custodySQL, string(requester.Tenant), string(grantID)).Scan(&originalRequest, &originalApproval); err != nil {
		t.Fatal("retain exact request and first-review custody before denial", err)
	}
	input := DenyInput{Authentication: reviewer, CommandID: m24Must(identity.NewCommandID()), GrantID: grantID,
		ExpectedVersion: 2, Reason: m24Must(impersonation.NewReason("private partial quorum denial")), Network: "192.0.2.12"}
	for _, variation := range []string{"requester", "tenant", "csrf", "stale-version", "past-pending-bound"} {
		wrong := input
		wrong.CommandID = m24Must(identity.NewCommandID())
		switch variation {
		case "requester":
			wrong.Authentication = requester
			writes.actor = "request-admin"
		case "tenant":
			wrong.Authentication.Tenant = "foreign-tenant"
		case "csrf":
			wrong.Authentication.CSRF = requester.CSRF
		case "stale-version":
			wrong.ExpectedVersion = 1
		case "past-pending-bound":
			wrong.ExpectedVersion = 3
		}
		_, err := service.PrepareDenial(ctx, wrong)
		writes.actor = "approve-admin"
		if err == nil {
			t.Fatal("partial-quorum denial admitted an invalid actor, tenant, credential or exact version", variation)
		}
		assertM24CommandEffects(t, ctx, pool, wrong.CommandID, 0)
	}
	prepared := m24Must(service.PrepareDenial(ctx, input))
	binding := m24Must(prepared.Binding())
	writes.base.activation.legacy.recovery[string(input.CommandID)] = binding
	writes.deny = true
	if result, err := service.Execute(ctx, prepared); !errors.Is(err, identity.ForbiddenError{}) || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("prepared partial denial ignored current exact-target and scope authorization", result.Outcome, err)
	}
	writes.deny = false
	assertM24CommandEffects(t, ctx, pool, input.CommandID, 0)
	denied := m24Must(service.Execute(ctx, prepared))
	if denied.Outcome != identity.CommitOutcomeCommitted || denied.Binding != binding || denied.Feature == nil || denied.Feature.BeforeVersion != 2 || denied.Feature.AfterVersion != 3 {
		t.Fatal("partial-quorum denial did not commit its original pending v2 to terminal v3 receipt")
	}
	assertM24CommandEffects(t, ctx, pool, input.CommandID, 1)
	var before, after int
	var payload, digest []byte
	var denier, target, requesterID string
	if err := pool.Raw().QueryRow(ctx, `SELECT before_version,after_version,encrypted_payload,request_digest,denier_id,target_id,requester_id
 FROM identity_impersonation.denials WHERE tenant_id=$1 AND grant_id=$2 AND command_id=$3`, string(requester.Tenant), string(grantID), string(input.CommandID)).
		Scan(&before, &after, &payload, &digest, &denier, &target, &requesterID); err != nil || before != 2 || after != 3 || denier != "approve-admin" || target != "target-user" || requesterID != "request-admin" || bytes.Contains(payload, []byte(input.Reason.StorageText())) {
		t.Fatal("partial denial lost its exact actor, request, private custody or version", err)
	}
	aadValues := map[string]string{
		"purpose": "identity.impersonation.postgres.denial.v1", "tenant": string(binding.TenantID), "grant": binding.RecordID,
		"command": string(binding.CommandID), "denier": string(binding.ActorID), "requester": requesterID, "target": string(binding.UserID),
		"intent": hex.EncodeToString(digest), "version": "2", "policy": binding.PolicyID, "policy_version": "1",
	}
	envelope := m24Must(secretenvelope.ParseEnvelope(payload))
	plain := m24Must(cfg.Envelopes.Decrypt(ctx, secretenvelope.DecryptRequest{Envelope: envelope, Context: m24Must(secretenvelope.NewContext(aadValues))}))
	if !bytes.Equal(plain, []byte(input.Reason.StorageText())) {
		t.Fatal("partial denial custody lost the exact private decision reason")
	}
	clear(plain)
	aadValues["version"] = "1"
	if plain, err := cfg.Envelopes.Decrypt(ctx, secretenvelope.DecryptRequest{Envelope: envelope, Context: m24Must(secretenvelope.NewContext(aadValues))}); err == nil {
		clear(plain)
		t.Fatal("positive denial custody could be opened under the old fixed-one version")
	}
	if replay := m24Must(service.Execute(ctx, prepared)); !reflect.DeepEqual(replay, denied) {
		t.Fatal("partial denial replay replaced its original receipt")
	}
	restarted := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	if recovered := m24Must(restarted.Recover(ctx, reviewer, binding)); !reflect.DeepEqual(recovered, denied) {
		t.Fatal("partial denial restart recovery lost its exact historical receipt")
	}
	if result, err := service.Execute(ctx, next); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("approval prepared before terminal denial completed quorum", result.Outcome, err)
	}
	assertM24DeniedEffects(t, ctx, pool, nextInput.CommandID)
	var retainedRequest, retainedApproval string
	if err := pool.Raw().QueryRow(ctx, custodySQL, string(requester.Tenant), string(grantID)).Scan(&retainedRequest, &retainedApproval); err != nil || originalRequest != retainedRequest || originalApproval != retainedApproval {
		t.Fatal("denial or stale approval rewrote the original request or first-review custody", err)
	}
	read := QuorumInput{Tenant: reviewer.Tenant, Bearer: reviewer.Bearer, GrantID: grantID}
	projected := m24Must(service.Quorum(ctx, read))
	if projected.Status != impersonation.StatusDenied || projected.RequiredApprovals != 2 ||
		len(projected.Approvals) != 1 || projected.Approvals[0].ApproverID != "approve-admin" {
		t.Fatal("terminal denial did not retain the original partial quorum metadata")
	}
	typed := m24Must(service.CurrentQuorum(ctx, read))
	if typed.GrantID != grantID || typed.Status != impersonation.StatusDenied || typed.Version != 3 || typed.RequiredApprovals != 2 ||
		len(typed.Approvals) != 1 || typed.Approvals[0].ApproverID != "approve-admin" || !typed.Approvals[0].DecidedAt.Equal(projected.Approvals[0].DecidedAt) {
		t.Fatal("typed current quorum did not report the committed denial marker version", typed.Status, typed.Version)
	}
	assertM24QuorumActivationNoSessionIssuance(t, ctx, pool)
	var active, markers int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity_impersonation.active_grants),
 (SELECT count(*) FROM identity_impersonation.denials WHERE tenant_id=$1 AND grant_id=$2)`, string(requester.Tenant), string(grantID)).Scan(&active, &markers); err != nil || active != 0 || markers != 1 {
		t.Fatal("partial denial created authority or duplicate terminal markers", active, markers, err)
	}
}

type m24QuorumDenialAuthorization struct {
	approvals *m24DistinctQuorumAuthorization
	denial    *m24DenialAuthorization
}

func (p *m24QuorumDenialAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	if caller.Request.Action == denyAction {
		return p.denial.Decide(ctx, caller)
	}
	return p.approvals.Decide(ctx, caller)
}
