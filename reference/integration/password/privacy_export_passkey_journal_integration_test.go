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
	passkeypg "github.com/faustbrian/go-passkey/postgres"
	database "github.com/faustbrian/go-postgres"
)

type nativePrivacyPasskeyWitness struct {
	canonical []byte
	tenant    identity.TenantID
	subject   identity.UserID
	createdAt time.Time
	lastUsed  time.Time
}

// Only the retained mapping metadata is seeded here. These fixtures do not
// claim native enrollment/signin writer tracking or authenticator coverage.
func prepareNativePrivacyPasskeyJournal(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, subject identity.UserID) (*passkeypg.PasskeyPrivacyExportContributor, nativePrivacyPasskeyWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("open native passkey mapping fixture transaction", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	var credentialBaseline, mappingsInstalled bool
	if err := tx.QueryRow(bounded, `SELECT to_regclass('identity.credential_references') IS NOT NULL,
 to_regclass('identity_passkey.credentials') IS NOT NULL`).Scan(&credentialBaseline, &mappingsInstalled); err != nil || !credentialBaseline {
		t.Fatal("passkey fixture requires the original installed kernel credential-reference history")
	}
	if !mappingsInstalled {
		history, err := (passkeypg.MigrationSource{}).Load(bounded)
		if err != nil {
			t.Fatal("load the actual passkey mapping migration", err)
		}
		for _, migration := range history {
			if _, err := tx.Exec(bounded, migration.UpSQL()); err != nil {
				t.Fatal("install the actual passkey mapping migration", err)
			}
		}
	}

	const otherSubject = "AAAAAAAAAAAAAAAAAAAABQ"
	if string(subject) == otherSubject {
		t.Fatal("passkey fixture requires a distinct out-of-scope subject")
	}
	if tag, err := tx.Exec(bounded, `INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,identifier_version,credential_version)
 VALUES($1,$2,'active',1,1,1,1)`, string(tenant), otherSubject); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed only the unrelated passkey fixture subject")
	}
	if tag, err := tx.Exec(bounded, `INSERT INTO identity_passkey.relying_parties(rp_namespace,rp_id)
 VALUES('m37-export-rp-a','m37-a.example.invalid'),('m37-export-rp-b','m37-b.example.invalid')`); err != nil || tag.RowsAffected() != 2 {
		t.Fatal("seed the two test-only passkey relying parties")
	}
	// Handles and credential IDs are structurally required synthetic fixture
	// bytes, never obtained from a real authenticator or selected for export.
	for _, owner := range []struct {
		rp, user string
		handle   byte
	}{
		{"m37-export-rp-a", string(subject), 1},
		{"m37-export-rp-b", string(subject), 2},
		{"m37-export-rp-a", otherSubject, 3},
	} {
		if tag, err := tx.Exec(bounded, `INSERT INTO identity_passkey.user_handles
 (rp_namespace,tenant_id,user_id,user_handle,authority_version) VALUES($1,$2,$3,$4,1)`, owner.rp, string(tenant), owner.user, bytes.Repeat([]byte{owner.handle}, 32)); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed an exact synthetic passkey fixture handle")
		}
	}
	createdAt := time.Date(2024, 1, 2, 3, 4, 5, 123456000, time.UTC)
	lastUsed := createdAt.Add(24 * time.Hour)
	for _, row := range []struct {
		rp, user, reference, state string
		label                      *string
		lastUsed                   *time.Time
		credential                 byte
	}{
		{"m37-export-rp-a", string(subject), "m37-passkey-a", "active", nativePrivacyPasskeyLabel("Original laptop"), &lastUsed, 11},
		{"m37-export-rp-b", string(subject), "m37-passkey-b", "revoked", nil, nil, 12},
		{"m37-export-rp-b", string(subject), "m37-passkey-c", "compromised", nativePrivacyPasskeyLabel("Retained backup"), nil, 13},
		{"m37-export-rp-a", otherSubject, "m37-passkey-outside", "active", nativePrivacyPasskeyLabel("Other subject"), nil, 14},
	} {
		if tag, err := tx.Exec(bounded, `INSERT INTO identity.credential_references
 (tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,2,'passkey',1,$4)`, string(tenant), row.user, row.reference, row.state == "active"); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed the exact test-only kernel passkey reference")
		}
		if tag, err := tx.Exec(bounded, `INSERT INTO identity_passkey.credentials
 (rp_namespace,tenant_id,user_id,reference_id,credential_id,version,state,display_label,created_at,last_used_at)
 VALUES($1,$2,$3,$4,$5,1,$6,$7,$8,$9)`, row.rp, string(tenant), row.user, row.reference, []byte{row.credential}, row.state, row.label, createdAt, row.lastUsed); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed the exact native persisted passkey metadata fixture")
		}
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit the original native passkey metadata fixture")
	}

	// Independent public-schema encoding excludes the unrelated subject and
	// every protocol identifier, mapping state, RP, handle and version field.
	canonical, err := json.Marshal([]struct {
		ID         string `json:"id"`
		Kind       string `json:"kind"`
		CreatedAt  string `json:"created_at"`
		Name       string `json:"name,omitempty"`
		LastUsedAt string `json:"last_used_at,omitempty"`
	}{
		{"m37-passkey-a", "passkey", createdAt.Format(time.RFC3339Nano), "Original laptop", lastUsed.Format(time.RFC3339Nano)},
		{"m37-passkey-b", "passkey", createdAt.Format(time.RFC3339Nano), "", ""},
		{"m37-passkey-c", "passkey", createdAt.Format(time.RFC3339Nano), "Retained backup", ""},
	})
	if err != nil {
		t.Fatal("encode independently expected passkey allowlist", err)
	}
	contributor, err := passkeypg.NewPasskeyPrivacyExportContributor(passkeypg.PasskeyPrivacyExportConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal("configure the actual staged passkey contributor", err)
	}
	return contributor, nativePrivacyPasskeyWitness{canonical: canonical, tenant: tenant, subject: subject, createdAt: createdAt, lastUsed: lastUsed}
}

func nativePrivacyPasskeyLabel(value string) *string { return &value }

// This direct fixture change proves staged-read independence from live mapping
// metadata; it is deliberately not evidence of a tracked native passkey writer.
func advanceNativePrivacyPasskeyFixture(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, subject identity.UserID, original nativePrivacyPasskeyWitness) {
	t.Helper()
	if original.tenant != tenant || original.subject != subject || len(original.canonical) == 0 {
		t.Fatal("passkey fixture mutation requires its original exact subject")
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("open the later passkey fixture transaction", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	var lockedSubject string
	if err := tx.QueryRow(bounded, `SELECT user_id FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 AND status='active' FOR UPDATE`, string(tenant), string(subject)).Scan(&lockedSubject); err != nil || lockedSubject != string(subject) {
		t.Fatal("lock the exact original passkey fixture subject", err)
	}
	const changedLabel = "Renamed after export"
	changedLastUsed := original.lastUsed.Add(time.Hour)
	var label string
	var lastUsed time.Time
	if err := tx.QueryRow(bounded, `UPDATE identity_passkey.credentials
 SET display_label=$3,last_used_at=$4
 WHERE tenant_id=$1 AND user_id=$2 AND rp_namespace='m37-export-rp-a'
 AND reference_id='m37-passkey-a' AND state='active' AND version=1
 AND display_label='Original laptop' AND created_at=$5 AND last_used_at=$6
 RETURNING display_label,last_used_at`, string(tenant), string(subject), changedLabel, changedLastUsed, original.createdAt, original.lastUsed).Scan(&label, &lastUsed); err != nil || label != changedLabel || !lastUsed.Equal(changedLastUsed) {
		t.Fatal("change only the exact persisted live passkey label and last-use fixture")
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit later live passkey fixture metadata")
	}
}

func proveNativePrivacyPasskeyJournal(t *testing.T, ctx context.Context, reader *kernel.PrivacyExportWorkerFragmentReader, lease kernel.PrivacyExportWorkerLease, original nativePrivacyPasskeyWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	record, valid := lease.Record()
	if !valid || len(original.canonical) == 0 {
		t.Fatal("passkey worker proof requires the original existing lease and expected allowlist")
	}
	snapshot := record.Snapshot.Record()
	if snapshot.TenantID != original.tenant || snapshot.SubjectID != original.subject || snapshot.ExportID != record.Job.ExportID || snapshot.TenantID != record.Job.TenantID || snapshot.SubjectID != record.Job.UserID {
		t.Fatal("passkey worker lease changed the original admitted subject or export")
	}
	binding, selected := record.Snapshot.Contributor("passkey")
	if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.Checkpoint.Position == 0 {
		t.Fatal("actual passkey owner did not capture a positive tracked staged checkpoint")
	}
	sessionBinding, selected := record.Snapshot.Contributor("identity/session")
	if !selected || sessionBinding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || sessionBinding.Checkpoint != binding.Checkpoint {
		t.Fatal("native session and passkey fragments did not retain the same admitted lifecycle cut")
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
	fragment, err := reader.ReadStaged(bounded, lease, "passkey", uint64(len(original.canonical)), &content)
	if err != nil || !bytes.Equal(content.Bytes(), original.canonical) || fragment != want {
		t.Fatal("passkey worker substituted live metadata or changed original authenticated fragment evidence", err)
	}
	if err := record.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(original.canonical))); err != nil {
		t.Fatal("passkey staged output failed the original authenticated scope and digest", err)
	}
	for _, maximum := range []uint64{0, uint64(len(original.canonical) - 1)} {
		var denied bytes.Buffer
		fragment, err := reader.ReadStaged(bounded, lease, "passkey", maximum, &denied)
		if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || denied.Len() != 0 {
			t.Fatal("staged passkey reader admitted a zero or too-tight byte ceiling", err)
		}
	}
}
