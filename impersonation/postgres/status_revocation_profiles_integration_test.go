//go:build integration

package impersonationpostgres

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/jackc/pgx/v5/pgconn"
)

// statusProfileGrant is one seeded lineage copied from the fixture's real
// fixed-one activation: the grant at state/version, approvals 1..approvals
// and, when active, an activation naming the last approval.
type statusProfileGrant struct {
	id                string
	required, version int16
	state             string
	approvals         int16
	active            int16
}

// seedStatusProfiles copies the fixed-one template lineage into quorum or
// direct-start shapes with triggers bypassed, then lets the template expire
// so only the seeded grants are live for the status change.
func (f *statusRevocationFixture) seedStatusProfiles(t *testing.T, grants ...statusProfileGrant) {
	t.Helper()
	tx := m24Must(f.pool.Raw().Begin(f.ctx))
	defer func() { _ = tx.Rollback(f.ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`SET LOCAL session_replication_role=replica`)
	for _, g := range grants {
		expiry := `g.expires_at`
		if g.required == 0 {
			expiry = `g.requested_at+interval '10 minutes'`
		}
		exec(`INSERT INTO identity_impersonation.grants(tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 SELECT g.tenant_id,$2,g.requester_id,g.target_id,g.request_digest,g.encrypted_payload,g.requested_at,`+expiry+`,$3,$4,$5
 FROM identity_impersonation.grants g WHERE g.tenant_id='m24-tenant' AND g.grant_id=$1`, string(f.grant), g.id, g.state, g.version, g.required)
		for k := int16(1); k <= g.approvals; k++ {
			command := statusProfileID(g.id, "approval", k)
			exec(`INSERT INTO identity_impersonation.approvals(tenant_id,grant_id,command_id,requester_id,target_id,request_digest,approver_id,encrypted_payload,decided_at,request_version)
 SELECT p.tenant_id,$2,$3,p.requester_id,p.target_id,p.request_digest,$5,p.encrypted_payload,p.decided_at,$4
 FROM identity_impersonation.approvals p WHERE p.tenant_id='m24-tenant' AND p.grant_id=$1`, string(f.grant), g.id, command, k, statusProfileApprover(k))
		}
		if g.active == 0 {
			continue
		}
		digest := sha256.Sum256([]byte("status-profile-derived:" + g.id))
		approval, approver := any(nil), any(nil)
		if g.approvals > 0 {
			approval, approver = statusProfileID(g.id, "approval", g.approvals), statusProfileApprover(g.approvals)
		}
		exec(`INSERT INTO identity_impersonation.active_grants(tenant_id,grant_id,activation_command_id,approval_command_id,actor_id,target_id,approver_id,
 request_digest,scope,policy_id,policy_version,actor_version,target_version,approver_version,approver_authority_version,authority_namespace,
 parent_id,parent_version,parent_digest_key,parent_digest,derived_digest_key,derived_digest,started_at,expires_at,state,version)
 SELECT a.tenant_id,$2,$3,$4,a.actor_id,a.target_id,$5,a.request_digest,a.scope,a.policy_id,a.policy_version,a.actor_version,a.target_version,
 CASE WHEN $4::text IS NULL THEN NULL ELSE a.approver_version END,CASE WHEN $4::text IS NULL THEN NULL ELSE a.approver_authority_version END,
 a.authority_namespace,a.parent_id,a.parent_version,a.parent_digest_key,a.parent_digest,a.derived_digest_key,$6,
 CASE WHEN $4::text IS NULL THEN g.requested_at ELSE a.started_at END,g.expires_at,'active',$7
 FROM identity_impersonation.active_grants a JOIN identity_impersonation.grants g ON g.tenant_id=a.tenant_id AND g.grant_id=$2
 WHERE a.tenant_id='m24-tenant' AND a.grant_id=$1`, string(f.grant), g.id, statusProfileID(g.id, "start", 1), approval, approver, digest[:], g.active)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	// Retire the template by letting it expire naturally, which keeps its
	// lineage valid for every reader.
	f.shiftIntoPast(t, string(f.grant))
}

func statusProfileApprover(k int16) string { return "quorum-admin-" + string(rune('0'+k)) }

// statusProfileID derives a distinct valid command-shaped identifier.
func statusProfileID(grant, purpose string, n int16) string {
	sum := sha256.Sum256([]byte(grant + purpose + string(rune('0'+n))))
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	id := make([]byte, 22)
	for i := range 21 {
		id[i] = alphabet[sum[i]%64]
	}
	id[21] = 'Q'
	return string(id)
}

func (f *statusRevocationFixture) profileSource(t *testing.T, service *Service) {
	t.Helper()
	f.profile = service
	f.participant = m24Must(NewStatusRevocationContributor(service))
	f.status = f.source(t, f.participant)
}

// assertProfileInventory lists the whole tenant through the selected profile
// service and requires each status-revoked grant at its terminal version.
func (f *statusRevocationFixture) assertProfileInventory(t *testing.T, reader *Service, want map[string]uint64) {
	t.Helper()
	page := m24Must(reader.readFilteredGrantInventory(f.ctx, "m24-tenant", "", 101, time.Now().UTC(), inventoryFilter{}))
	seen := 0
	for _, entry := range page {
		version, ok := want[string(entry.GrantID)]
		if !ok {
			continue
		}
		seen++
		if entry.Status != impersonation.StatusRevoked || entry.Version != version {
			t.Fatal("status-revoked grant decoded with the wrong state", entry.GrantID, entry.Status, entry.Version)
		}
	}
	if seen != len(want) {
		t.Fatal("inventory omitted a status-revoked grant", seen, len(want))
	}
}

func TestStatusRevocationQuorumAndDirectProfilesPostgres(t *testing.T) {
	t.Run("quorum-pending-approved-active", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-three-reviewers", 1, 3))
		f.profileSource(t, m24Must(NewConfigurableQuorumServiceWithStatusRevocation(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})))
		pending, approved, active := statusProfileID("q", "pending", 1), statusProfileID("q", "approved", 1), statusProfileID("q", "active", 1)
		f.seedStatusProfiles(t,
			statusProfileGrant{id: pending, required: 3, state: "pending_approval", version: 2, approvals: 1},
			statusProfileGrant{id: approved, required: 3, state: "approved", version: 4, approvals: 3},
			statusProfileGrant{id: active, required: 3, state: "approved", version: 4, approvals: 3, active: 5})
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("quorum status change did not commit")
		}
		for grant, want := range map[string]int16{pending: 2, approved: 4, active: 5} {
			f.assertProfileMarker(t, grant, want)
		}
		revoked := map[string]uint64{pending: 3, approved: 5, active: 6}
		f.assertProfileInventory(t, f.profile, revoked)
		// A service composed without status revocation still lists them.
		f.assertProfileInventory(t, m24Must(NewServiceWithConfigurableQuorum(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})), revoked)
		var state string
		var version int16
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version FROM identity_impersonation.active_grants WHERE tenant_id='m24-tenant' AND grant_id=$1`, active).Scan(&state, &version); err != nil || state != "revoked" || version != 6 {
			t.Fatal("quorum activation was not revoked at version six", state, version, err)
		}
		// The approval fence refuses advancing the status-revoked pending grant.
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_impersonation.grants SET version=3 WHERE tenant_id='m24-tenant' AND grant_id=$1`, pending)
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "23514" {
			t.Fatal("a status-revoked quorum grant accepted another approval step", err)
		}
	})
	t.Run("quorum-change-revokes-older-count", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-three-reviewers", 1, 3))
		f.profileSource(t, m24Must(NewConfigurableQuorumServiceWithStatusRevocation(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})))
		older, current := statusProfileID("q2", "active", 1), statusProfileID("q3", "pending", 1)
		f.seedStatusProfiles(t,
			statusProfileGrant{id: older, required: 2, state: "approved", version: 3, approvals: 2, active: 4},
			statusProfileGrant{id: current, required: 3, state: "pending_approval", version: 1})
		input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("a live grant from before the quorum change blocked the suspension")
		}
		f.assertProfileMarker(t, older, 4)
		f.assertProfileMarker(t, current, 1)
		var state string
		var version int16
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version FROM identity_impersonation.active_grants WHERE tenant_id='m24-tenant' AND grant_id=$1`, older).Scan(&state, &version); err != nil || state != "revoked" || version != 5 {
			t.Fatal("the N=2 activation was not revoked at version five", state, version, err)
		}
	})
	t.Run("quorum-missing-approval-aborts", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-three-reviewers", 1, 3))
		f.profileSource(t, m24Must(NewConfigurableQuorumServiceWithStatusRevocation(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})))
		f.seedStatusProfiles(t, statusProfileGrant{id: statusProfileID("q", "broken", 1), required: 3, state: "pending_approval", version: 3, approvals: 1})
		f.assertProfileAborted(t)
	})
	t.Run("direct-active", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithoutApproval(config.Policy.ID(), config.Policy.Version()))
		f.profileSource(t, m24Must(NewDirectStartServiceWithStatusRevocation(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})))
		direct := statusProfileID("d", "active", 1)
		f.seedStatusProfiles(t, statusProfileGrant{id: direct, required: 0, state: "requested", version: 1, active: 1})
		input := statusRevocationRequest(t, "request-admin", "identity.admin.user-ban", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("direct-start status change did not commit")
		}
		f.assertProfileMarker(t, direct, 1)
		var state string
		var version int16
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version FROM identity_impersonation.active_grants WHERE tenant_id='m24-tenant' AND grant_id=$1`, direct).Scan(&state, &version); err != nil || state != "revoked" || version != 2 {
			t.Fatal("direct activation was not revoked at version two", state, version, err)
		}
	})
	t.Run("family-switch-revokes-both", func(t *testing.T) {
		f := newStatusRevocationFixture(t, "active")
		config := f.native.config
		config.Policy = m24Must(impersonation.NewPolicyWithoutApproval(config.Policy.ID(), config.Policy.Version()))
		f.profileSource(t, m24Must(NewDirectStartServiceWithStatusRevocation(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})))
		// The tenant switched from a two-reviewer quorum to direct start while
		// a grant from each family is live; one ban revokes both.
		older, direct := statusProfileID("q2", "switch", 1), statusProfileID("d", "switch", 1)
		f.seedStatusProfiles(t,
			statusProfileGrant{id: older, required: 2, state: "approved", version: 3, approvals: 2, active: 4},
			statusProfileGrant{id: direct, required: 0, state: "requested", version: 1, active: 1})
		input := statusRevocationRequest(t, "request-admin", "identity.admin.user-ban", 1, 1)
		if result := m24Must(executeStatusRevocationSource(f.ctx, f.status, input)); result.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("a live grant from the old family delayed the ban")
		}
		f.assertProfileMarker(t, older, 4)
		f.assertProfileMarker(t, direct, 1)
		revoked := map[string]uint64{older: 5, direct: 2}
		f.assertProfileInventory(t, f.profile, revoked)
		f.assertProfileInventory(t, m24Must(NewServiceWithDirectStart(f.pool, config, ActivationConfig{LookupKey: f.native.activation.key})), revoked)
		for grant, want := range map[string]int16{older: 5, direct: 2} {
			var state string
			var version int16
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version FROM identity_impersonation.active_grants WHERE tenant_id='m24-tenant' AND grant_id=$1`, grant).Scan(&state, &version); err != nil || state != "revoked" || version != want {
				t.Fatal("activation was not revoked at its own next version", grant, state, version, err)
			}
		}
	})
}

func (f *statusRevocationFixture) assertProfileMarker(t *testing.T, grant string, before int16) {
	t.Helper()
	var markerBefore, markerAfter int16
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT before_version,after_version FROM identity_impersonation.status_revocations WHERE tenant_id='m24-tenant' AND grant_id=$1`, grant).Scan(&markerBefore, &markerAfter); err != nil || markerBefore != before || markerAfter != before+1 {
		t.Fatal("status marker carries the wrong profile version", grant, markerBefore, markerAfter, err)
	}
}

func (f *statusRevocationFixture) assertProfileAborted(t *testing.T) {
	t.Helper()
	input := statusRevocationRequest(t, "target-user", "identity.user.suspend", 1, 1)
	result, err := executeStatusRevocationSource(f.ctx, f.status, input)
	if _, closed := errors.AsType[identity.NotCommittedError](err); !closed || result.CommitOutcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("status source accepted a lineage outside the service's profile", err)
	}
	var effects int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_impersonation.status_revocations)+(SELECT count(*) FROM identity.status_impersonation_checkpoints)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatal("aborted profile left terminal effects or acknowledgement", effects, err)
	}
}
