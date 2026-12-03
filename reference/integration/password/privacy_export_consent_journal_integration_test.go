//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	database "github.com/faustbrian/go-postgres"
)

type nativePrivacyConsentWitness struct {
	canonical []byte
	tenant    identity.TenantID
	subject   identity.UserID
	grantedAt time.Time
	expiresAt time.Time
}

// Only retained consent metadata is seeded here. The actual native contributor
// captures it in the password-origin export transaction; these SQL fixtures do
// not prove native authorization, approval, withdrawal or expiry writer tracking.
func prepareNativePrivacyConsentJournal(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, subject identity.UserID) (*oauthpg.ConsentPrivacyExportContributor, nativePrivacyConsentWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	const schema = "oauth_m37_export"
	base := oauthpg.MigrationSource{Schema: schema, Version: 470}
	consent := oauthpg.ConsentMigrationSource{Base: base, Schema: schema, Version: 471}
	expiry := oauthpg.ConsentExpiryMigrationSource{Base: consent, Schema: schema, Version: 472}
	history, err := expiry.Load(bounded)
	if err != nil {
		t.Fatal("load the actual consent-management and nullable-expiry migration history", err)
	}
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("open native consent metadata fixture transaction", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	for _, migration := range history {
		if _, err := tx.Exec(bounded, migration.UpSQL()); err != nil {
			t.Fatal("install the original native consent migration without changing its constraints", err)
		}
	}

	const otherTenant = "AAAAAAAAAAAAAAAAAAAABg"
	const otherSubject = "AAAAAAAAAAAAAAAAAAAABQ"
	if string(tenant) == otherTenant || string(subject) == otherSubject {
		t.Fatal("consent fixture requires distinct out-of-scope tenant and subject")
	}
	grantedAt := time.Now().UTC().Truncate(time.Microsecond)
	expiresAt := grantedAt.Add(time.Hour)
	revokedAt := grantedAt.Add(-time.Hour)
	legacyGrantedAt := grantedAt.Add(-24 * time.Hour)
	// Consent IDs deliberately run opposite to the native client-key order.
	// OAuth's real migration owns no identity FK; no grant, protocol bearer or
	// fabricated native consent-writing effect is needed for these retained rows.
	for _, row := range []struct {
		id, tenant, subject, client, scopes, state string
		grantedAt                                  time.Time
		expiresAt                                  *time.Time
		revokedCommand                             *string
		revokedAt                                  *time.Time
	}{
		{"AAAAAAAAAAAAAAAAAAAAAQ", string(tenant), string(subject), "z-client", `["email","openid","profile"]`, "active", grantedAt, &expiresAt, nil, nil},
		{"AAAAAAAAAAAAAAAAAAAAAg", string(tenant), string(subject), "a-client", `["openid","profile"]`, "revoked", legacyGrantedAt, nil, nativePrivacyConsentCommand("m37-retained-withdrawal"), &revokedAt},
		{"AAAAAAAAAAAAAAAAAAAAAw", otherTenant, string(subject), "z-client", `["email"]`, "active", grantedAt, &expiresAt, nil, nil},
		{"AAAAAAAAAAAAAAAAAAAABA", string(tenant), otherSubject, "z-client", `["profile"]`, "active", grantedAt, &expiresAt, nil, nil},
	} {
		if tag, err := tx.Exec(bounded, `INSERT INTO oauth_m37_export.consents
 (consent_id,tenant_id,user_id,client_id,client_version,scopes,granted_at,version,
 state,generation,revoked_command,revoked_at,client_fingerprint,expires_at)
 VALUES($1,$2,$3,$4,1,$5::jsonb,$6,1,$7,1,$8,$9,$10,$11)`,
			row.id, row.tenant, row.subject, row.client, row.scopes, row.grantedAt,
			row.state, row.revokedCommand, row.revokedAt, bytes.Repeat([]byte{7}, 32), row.expiresAt); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed exact retained native consent metadata without a protocol credential")
		}
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit the original native consent metadata fixture", err)
	}

	// Independent public-schema encoding includes the revoked legacy row, omits
	// its genuinely absent expiry, and excludes both foreign scope partitions.
	canonical, err := json.Marshal([]struct {
		ID        string   `json:"id"`
		ClientID  string   `json:"client_id"`
		Scopes    []string `json:"scopes"`
		CreatedAt string   `json:"created_at"`
		ExpiresAt string   `json:"expires_at,omitempty"`
	}{
		{"AAAAAAAAAAAAAAAAAAAAAQ", "z-client", []string{"email", "openid", "profile"}, grantedAt.Format(time.RFC3339Nano), expiresAt.Format(time.RFC3339Nano)},
		{"AAAAAAAAAAAAAAAAAAAAAg", "a-client", []string{"openid", "profile"}, legacyGrantedAt.Format(time.RFC3339Nano), ""},
	})
	if err != nil {
		t.Fatal("encode independently expected consent allowlist", err)
	}
	contributor, err := oauthpg.NewConsentPrivacyExportContributor(oauthpg.ConsentPrivacyExportConfig{Schema: schema, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal("configure the actual staged consent contributor", err)
	}
	return contributor, nativePrivacyConsentWitness{canonical: canonical, tenant: tenant, subject: subject, grantedAt: grantedAt, expiresAt: expiresAt}
}

func nativePrivacyConsentCommand(value string) *string { return &value }

// This exact SQL change proves staged-read independence from current consent
// metadata, not native consent-writer or lifecycle-frontier tracking.
func advanceNativePrivacyConsentFixture(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, subject identity.UserID, original nativePrivacyConsentWitness) {
	t.Helper()
	if original.tenant != tenant || original.subject != subject || len(original.canonical) == 0 {
		t.Fatal("consent fixture mutation requires its original exact subject")
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("open the later consent fixture transaction", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	var lockedSubject string
	if err := tx.QueryRow(bounded, `SELECT user_id FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 AND status='active' FOR UPDATE`, string(tenant), string(subject)).Scan(&lockedSubject); err != nil || lockedSubject != string(subject) {
		t.Fatal("lock the exact original consent fixture subject", err)
	}
	changedApproval := original.grantedAt.Add(time.Minute)
	changedExpiry := original.expiresAt.Add(2 * time.Minute)
	var scopes, version string
	var grantedAt, expiresAt time.Time
	if err := tx.QueryRow(bounded, `UPDATE oauth_m37_export.consents
 SET scopes='["openid"]'::jsonb,granted_at=$3,expires_at=$4,version=2
 WHERE tenant_id=$1 AND user_id=$2 AND consent_id='AAAAAAAAAAAAAAAAAAAAAQ'
 AND client_id='z-client' AND state='active' AND generation=1 AND version=1
 AND scopes='["email","openid","profile"]'::jsonb AND granted_at=$5 AND expires_at=$6
 RETURNING scopes::text,granted_at,expires_at,version::text`, string(tenant), string(subject),
		changedApproval, changedExpiry, original.grantedAt, original.expiresAt).Scan(&scopes, &grantedAt, &expiresAt, &version); err != nil || scopes != `["openid"]` || !grantedAt.Equal(changedApproval) || !expiresAt.Equal(changedExpiry) || version != "2" {
		t.Fatal("change only the exact persisted live consent scopes, approval and expiry")
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit later live consent fixture metadata", err)
	}
}

func proveNativePrivacyConsentJournal(t *testing.T, ctx context.Context, reader *kernel.PrivacyExportWorkerFragmentReader, lease kernel.PrivacyExportWorkerLease, original nativePrivacyConsentWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	record, valid := lease.Record()
	if !valid || len(original.canonical) == 0 {
		t.Fatal("consent worker proof requires the original existing lease and expected allowlist")
	}
	snapshot := record.Snapshot.Record()
	if snapshot.TenantID != original.tenant || snapshot.SubjectID != original.subject || snapshot.ExportID != record.Job.ExportID || snapshot.TenantID != record.Job.TenantID || snapshot.SubjectID != record.Job.UserID {
		t.Fatal("consent worker lease changed the original admitted subject or export")
	}
	binding, selected := record.Snapshot.Contributor("oauth-server")
	if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.Checkpoint.Position == 0 {
		t.Fatal("actual consent owner did not capture a positive tracked staged checkpoint")
	}
	sessionBinding, selected := record.Snapshot.Contributor("identity/session")
	if !selected || sessionBinding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || sessionBinding.Checkpoint != binding.Checkpoint {
		t.Fatal("native session and consent fragments did not retain the same admitted lifecycle cut")
	}
	want := identity.PrivacyExportFragmentV1{
		ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
		CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch,
		EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
		ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
		ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
		RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint,
		SchemaMajor: 1, Classification: identity.PrivacyExportFragmentData,
		ContentLength: uint64(len(original.canonical)), ContentDigest: sha256.Sum256(original.canonical),
	}
	var content bytes.Buffer
	fragment, err := reader.ReadStaged(bounded, lease, "oauth-server", uint64(len(original.canonical)), &content)
	if err != nil || !bytes.Equal(content.Bytes(), original.canonical) || fragment != want {
		t.Fatal("consent worker substituted live metadata, lost consent-ID ordering or changed original authenticated fragment evidence", err)
	}
	if err := record.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(original.canonical))); err != nil {
		t.Fatal("consent staged output failed the original authenticated scope and digest", err)
	}
	for _, maximum := range []uint64{0, uint64(len(original.canonical) - 1)} {
		var denied bytes.Buffer
		fragment, err := reader.ReadStaged(bounded, lease, "oauth-server", maximum, &denied)
		if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || denied.Len() != 0 {
			t.Fatal("staged consent reader admitted a zero or too-tight byte ceiling", err)
		}
	}
}
