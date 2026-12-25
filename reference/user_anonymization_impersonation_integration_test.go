//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresUserAnonymizationImpersonationReasons(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeImpersonationReasons: true, anonymizePendingStatus: true,
	}, true)
}

const referenceImpersonationAnonymizationKeyVersion = 9

// configureReferenceImpersonationAnonymization selects the impersonation
// store, which installs the full v1-v13 chain, and its reason erasure worker.
func configureReferenceImpersonationAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	policy, err := impersonation.NewPolicy("reference-support-v1", c.OTP.RequestKeys.Policy.PolicyVersion)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := session.NewDigestKey(8, bytes.Repeat([]byte{0xc9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	c.Impersonation = &reference.ImpersonationConfiguration{
		Policy: policy, Activation: impersonationpg.ActivationConfig{LookupKey: lookup}, EnvelopeKey: "issue-envelope",
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceImpersonationAnonymizationKeyVersion, [32]byte{0x91})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.ImpersonationReasons = &reference.UserAnonymizationImpersonationReasonConfig{
		CurrentKeyVersion:      referenceImpersonationAnonymizationKeyVersion,
		RetainedKeys:           map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceImpersonationAnonymizationKeyVersion: key},
		EnableOwnerApplication: true,
	}
}

// proveReferenceImpersonationReasonAnonymization seeds grants naming the
// anonymized user directly in the selected v13 store, then shows the worker
// keeps a live grant pending, the scheduled Resume pass completes the scope
// once that grant is terminal, and the owner applies the original receipt.
func proveReferenceImpersonationReasonAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationImpersonationReasons()
	if err != nil {
		t.Fatal("initialized Reference impersonation reason worker", err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'reference-support-admin','active',1),($1,'reference-revoker','active',1)
 ON CONFLICT DO NOTHING`, string(scope.TenantID))
	grant := func(id string, at time.Time) {
		t.Helper()
		exec(`INSERT INTO identity_impersonation.grants(tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,'reference-support-admin',$3,$4,'\x01'::bytea,$5,$6,'pending_approval',1,1)`,
			string(scope.TenantID), id, string(scope.UserID), bytes.Repeat([]byte{7}, 32), at, at.Add(impersonation.ApprovalLifetime))
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	grant("AAAAAAAAAAAAAAAAAAAAAQ", now.Add(-time.Hour))
	grant("AAAAAAAAAAAAAAAAAAAAAg", now)
	payload := func(id string) int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT octet_length(encrypted_payload) FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(scope.TenantID), id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The proof's target starts under a lawful hold: nothing is erased.
	result, err := worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != impersonationpg.ReasonAnonymizationPending || !result.Held || payload("AAAAAAAAAAAAAAAAAAAAAQ") == 0 {
		t.Fatal("contribution under the target's hold", string(result.State), result.Held, err)
	}
	exec(`UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`,
		string(scope.TenantID), string(scope.UserID))
	result, err = worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != impersonationpg.ReasonAnonymizationPending || result.Held || payload("AAAAAAAAAAAAAAAAAAAAAQ") != 0 || payload("AAAAAAAAAAAAAAAAAAAAAg") == 0 {
		t.Fatal("contribution with a live grant", string(result.State), result.Held, payload("AAAAAAAAAAAAAAAAAAAAAQ"), payload("AAAAAAAAAAAAAAAAAAAAAg"), err)
	}
	if _, err := worker.ApplyToOwner(ctx, scope); err == nil {
		t.Fatal("the owner applied a receipt before the consumer completed")
	}
	// The live grant reaches a terminal decision; the next scheduled pass,
	// which knows no scope, completes it.
	exec(`INSERT INTO identity_impersonation.revocations(tenant_id,grant_id,command_id,revoker_id,requester_id,target_id,request_digest,policy_id,policy_version,before_version,after_version,encrypted_payload,revoked_at)
 VALUES($1,'AAAAAAAAAAAAAAAAAAAAAg','AQAAAAAAAAAAAAAAAAAAAg','reference-revoker','reference-support-admin',$2,$3,'reference-support-v1',1,1,2,'\x01'::bytea,clock_timestamp())`,
		string(scope.TenantID), string(scope.UserID), bytes.Repeat([]byte{7}, 32))
	page, err := worker.Resume(ctx, scope.TenantID, kernel.UserAnonymizeCascadeScope{}, 10, 100)
	if err != nil || page.Examined != 1 || page.Completed != 1 || page.Next != scope || payload("AAAAAAAAAAAAAAAAAAAAAg") != 0 {
		t.Fatalf("scheduled resume = %#v, %v", page, err)
	}
	ack, err := worker.AcknowledgementStatus(ctx, scope)
	if err != nil || ack.Record().Status != identity.LifecycleAcknowledgementApplied || ack.Record().ConsumerID != "identity/impersonation" {
		t.Fatal("completed scope has no Applied acknowledgement", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != ack.Record().Digest {
		t.Fatal("owner did not apply the original receipt", err)
	}
	if again, err := worker.ApplicationStatus(ctx, scope); err != nil || again != applied {
		t.Fatal("owner application status changed", err)
	}
}
