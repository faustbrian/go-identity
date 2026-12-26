//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// The anonymization target links a real social account, signs in to the
// preview through a real two-origin proxied callback, which records its
// pseudonymous account association, and a real cascade is admitted. The
// identity/oauth/proxy worker acknowledges once while keeping the
// association, the owner applies it, and a new proxied handoff for the target
// is refused without a session.
func TestReferencePostgresUserAnonymizationOAuthProxy(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true, anonymizeOAuth: true, anonymizeOAuthProxy: true,
	}, true)
}

const referenceOAuthProxyAnonymizationKeyVersion = 11

func configureReferenceOAuthProxyAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceOAuthProxyAnonymizationKeyVersion, [32]byte{0x70})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.OAuthProxy = &reference.UserAnonymizationOAuthConfig{
		CurrentKeyVersion: referenceOAuthProxyAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceOAuthProxyAnonymizationKeyVersion: key},
	}
}

// readReferenceProxyAssociations returns the target's preview account
// associations over settled bindings, as flow and origin command pairs.
func readReferenceProxyAssociations(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT a.flow_id||'/'||a.origin_command_id FROM identity_social.proxy_preview_account_associations a
 JOIN identity_social.proxy_preview_bindings b USING (tenant_id,flow_id) WHERE a.tenant_id=$1 AND a.user_id=$2 AND b.version=2 ORDER BY a.flow_id`,
		otpTenant, string(user))
	if err != nil {
		t.Fatal("read the target's preview account associations", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// proveReferenceOAuthProxyAnonymization runs the identity/oauth/proxy worker
// after the identity/oauth worker on the real admitted cascade.
func proveReferenceOAuthProxyAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, owner *reference.UserAnonymizationService,
	admin reference.AdminUserAnonymizeSession, admitted identity.CommandResult, c reference.StoreConfiguration, app *http.Client, base, origin string) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationOAuthProxy()
	if err != nil {
		t.Fatal("initialized Reference OAuth proxy anonymization worker", err)
	}
	associations := readReferenceProxyAssociations(t, ctx, f, scope.UserID)
	if len(associations) != 1 {
		t.Fatal("the proxied sign-in did not record one settled association for the target", associations)
	}
	if got, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, oauthpg.ErrUserAnonymizationAcknowledgementAbsent) || got != (kernel.AppliedUserAnonymizeOAuthProxy{}) {
		t.Fatal("the owner did not report the absent proxy acknowledgement as pending", err)
	}
	completed, err := worker.Complete(ctx, scope)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != oauthpg.UserAnonymizationApplied || record.ConsumerID != "identity/oauth/proxy" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.MutationVersion != 1 {
		t.Fatal("the proxy worker did not acknowledge the admitted cascade", err)
	}
	if got := readReferenceProxyAssociations(t, ctx, f, scope.UserID); len(got) != 1 || got[0] != associations[0] {
		t.Fatal("the proxy worker changed the pseudonymous association", got)
	}
	if again, err := worker.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated proxy completion did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Acknowledgement.Record() != record {
		t.Fatal("proxy acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact proxy acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated proxy owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("proxy application status did not return the original owner application", err)
	}
	status, err := owner.Status(ctx, admitted.Binding, admin)
	if err != nil || status.State != identity.RevocationPending || status.CascadeID != scope.CascadeID {
		t.Fatal("status did not report the original pending cascade", err)
	}
	for _, consumer := range status.Consumers {
		want := consumer.ID == "identity/oauth" || consumer.ID == "identity/oauth/proxy"
		if (consumer.OwnerAppliedAt != nil) != want {
			t.Fatal("status did not report exactly the two OAuth owner applications", consumer.ID)
		}
	}
	proxy := *f.anonymizeOAuthProxy
	proxy.anonymized = true
	proxy.prove(t, ctx, c, features, app, base, origin, scope.UserID)
	if got := readReferenceProxyAssociations(t, ctx, f, scope.UserID); len(got) != 1 || got[0] != associations[0] {
		t.Fatal("the refused handoff added an association", got)
	}
	t.Logf("identity/oauth/proxy acknowledged cascade %s, kept its association and refused a new proxied handoff", scope.CascadeID)
}
