//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderDeletionSCIM(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionSCIM: true})
}

func TestReferencePostgresSSOProviderDeletionSCIMConfiguredBlock(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, ssoProviderDeletionHTTPS: true, ssoProviderDeletionSCIM: true, ssoProviderDeletionSCIMConfigured: true})
}

func referenceSSOProviderDeletionSCIMSelection(t *testing.T, ctx context.Context, features reference.FeatureSet, org organization.ID,
	operator organization.Authentication, until time.Time) reference.SSOProviderDeletionSCIMConfiguration {
	t.Helper()
	actor, epoch := referenceSSOProviderDeletionAuditOperator(t, ctx, features, operator)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x41, 0x96, 0x82})
	if err != nil {
		t.Fatal(err)
	}
	return reference.SSOProviderDeletionSCIMConfiguration{
		Authorization: referenceSSOProviderDeletionAuthorization{referenceSSOProviderUpdatePolicy(t, actor.UserID, org, epoch, until)},
		Signing:       ssopg.ProviderDeletionSCIMAcknowledgementConfig{CurrentKeyVersion: 7, Keys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key}},
		CursorKey:     [32]byte{0xa4}, Limits: scim.DefaultLimits(),
	}
}

// These are pre-existing physical connection fixtures, not fabricated deletion
// evidence. Deletion admission, retirement, checkpoints and signed application
// all execute through the real selected owners under genuine operator sessions.
func prepareReferenceSSOProviderDeletionSCIMHistory(t *testing.T, ctx context.Context, f liveStores, org organization.ID, provider sso.ProviderID, configured bool) {
	t.Helper()
	for i, scope := range []struct {
		id, provider string
		managed      bool
	}{
		{"AAAAAAAAAAAAAAAAAAAAAQ", string(provider), true},
		{"AAAAAAAAAAAAAAAAAAAAAg", string(provider), true},
		{"AAAAAAAAAAAAAAAAAAAAAw", "independent-scim-provider", true},
		{"0-configured-block", string(provider), false},
	} {
		if i == 3 && !configured {
			continue
		}
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO scim.connections
 (tenant_id,organization_id,provider_id,connection_id,credential_id,credential_digest,configuration_digest,version,state,expires_at,authority_version,organization_credential_version,command_id,effect_digest)
 VALUES($1,$2,$3,$4,'retained-scim-fixture',sha256('retained-credential'),sha256('retained-configuration'),1,'active',clock_timestamp()+interval '1 hour',1,1,$5,sha256('retained-effect'))`,
			otpTenant, org, scope.provider, scope.id, string(enterpriseCommand(t))); err != nil {
			t.Fatal("prepare existing connection history before deletion", err)
		}
		if scope.managed {
			if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO scim.managed_connections
 (tenant_id,organization_id,provider_id,connection_id,mappings,deprovision_policy)
 VALUES($1,$2,$3,$4,$5,'remove-membership')`, otpTenant, org, scope.provider, scope.id, []byte(`[{"source":"userName","target":"username","writable":true}]`)); err != nil {
				t.Fatal("prepare managed connection metadata", err)
			}
		}
	}
}

func proveReferenceSSOProviderDeletionSCIM(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, org organization.ID,
	provider sso.ProviderID, cascade organization.CascadeID, generation uint64, operator organization.Authentication,
	signing ssopg.ProviderDeletionSCIMAcknowledgementConfig, configured bool) {
	t.Helper()
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if before.pending != 9 || before.consumers != 9 || before.cascadeState != "pending" {
		t.Fatal("SCIM must start from genuine pending nine-consumer browser admission")
	}
	handle, err := features.SSOProviderDeletionSCIM()
	if err != nil {
		t.Fatal("selected graph did not expose SCIM settlement", err)
	}
	r := reference.SSOProviderDeletionSCIMScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"), ProviderID: provider, CascadeID: cascade, Generation: generation}
	query := ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1}
	foreign := r
	foreign.Generation++
	if out, err := handle.Settle(ctx, foreign, query); err == nil || out.Progress.Revision != 0 || out.Acknowledgement.Valid() {
		t.Fatal("foreign generation acquired progress", err)
	}
	first, err := handle.Settle(ctx, r, query)
	if configured {
		if err != nil || first.Blocked.ConnectionID != "0-configured-block" || first.Progress.Revision != 0 || first.Acknowledgement.Valid() {
			t.Fatal("configured connection was skipped or mutated", err)
		}
		var active int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND state='active'`, otpTenant, org, provider).Scan(&active); err != nil || active != 3 {
			t.Fatal("blocked inventory changed connection authority", err)
		}
		if !reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)), before) {
			t.Fatal("configured block acknowledged consumer work")
		}
		return
	}
	if err != nil || first.Progress.Revision != 1 || first.Progress.SettledCount != 1 || first.Progress.Exhausted || first.Checkpoint.Outcome != identity.CommitOutcomeCommitted || first.Acknowledgement.Valid() {
		t.Fatal("selected Reference port did not retire exactly one connection", err)
	}
	// Each call reconstructs the native owner. Re-obtain the graph port as well;
	// progress and exact original recovery must remain database-owned.
	handle, err = features.SSOProviderDeletionSCIM()
	if err != nil {
		t.Fatal(err)
	}
	query.ExpectedRevision = 1
	second, err := handle.Settle(ctx, r, query)
	if err != nil || second.Progress.Revision != 2 || second.Progress.SettledCount != 2 || second.Progress.Exhausted || second.Acknowledgement.Valid() {
		t.Fatal("second exact bounded page lost native progress", err)
	}
	query.ExpectedRevision = 2
	last, err := handle.Settle(ctx, r, query)
	if err != nil || !last.Progress.Exhausted || last.Progress.Revision != 3 || last.Progress.SettledCount != 2 || !last.Acknowledgement.Valid() {
		t.Fatal("terminal native page did not apply signed scim-only proof", err)
	}
	wire, err := last.Acknowledgement.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	proof, err := identity.ParseLifecycleAcknowledgementV1(wire, signing.Keys[signing.CurrentKeyVersion])
	if err != nil {
		t.Fatal("native receipt is not authentic", err)
	}
	record := proof.Record()
	if record.ConsumerID != "scim" || record.CascadeID != identity.CascadeID(cascade) || record.Generation != generation || record.CheckpointVersion != 3 {
		t.Fatal("receipt escaped exact consumer/generation/checkpoint")
	}
	query.RecoverCheckpoint = last.Checkpoint.Binding.CommandID
	recovered, err := handle.Settle(ctx, r, query)
	if err != nil || recovered.Progress != last.Progress || !reflect.DeepEqual(recovered.Checkpoint, last.Checkpoint) {
		t.Fatal("terminal recovery changed original native command", err)
	}
	recoveredWire, err := recovered.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(recoveredWire, wire) {
		t.Fatal("terminal recovery changed signed proof", err)
	}
	defer clear(recoveredWire)
	query.ExpectedRevision, query.RecoverCheckpoint = 0, first.Checkpoint.Binding.CommandID
	replayed, err := handle.Settle(ctx, r, query)
	if err != nil || replayed.Progress != first.Progress || !reflect.DeepEqual(replayed.Checkpoint, first.Checkpoint) || replayed.Acknowledgement.Valid() {
		t.Fatal("later progress replaced exact original checkpoint", err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var conserved bool
	var retained []byte
	err = f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND state='revoked')=2
 AND (SELECT count(*) FROM scim.connections WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='independent-scim-provider' AND state='active')=1
 AND (SELECT count(*) FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$4 AND generation=$5 AND consumer_id<>'scim' AND state='pending')=8,
 (SELECT scim_acknowledgement FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$4 AND generation=$5 AND consumer_id='scim' AND state='applied')`,
		otpTenant, org, provider, raw, generation).Scan(&conserved, &retained)
	if err != nil || !conserved || !bytes.Equal(retained, wire) {
		t.Fatal("SCIM settlement changed unrelated connection or consumer authority", err)
	}
	defer clear(retained)
	want := before
	want.pending--
	if !reflect.DeepEqual(referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)), want) {
		t.Fatal("SCIM settlement terminalized provider or another consumer")
	}
	if audit, err := features.SSOProviderDeletionAudit(); audit != nil || err == nil {
		t.Fatal("schema predecessor selected audit runtime")
	}
	if orgHandle, err := features.SSOProviderDeletionOrganization(); orgHandle != nil || err == nil {
		t.Fatal("schema predecessor selected organization runtime")
	}
}
