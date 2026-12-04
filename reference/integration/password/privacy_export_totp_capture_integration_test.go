//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

const nativePrivacyTOTPCaptureProfile = "privacy-export-totp-capture"

func TestNativePrivacyExportTOTPCaptureIntegration(t *testing.T) {
	testPrimaryPasswordCredentialIntegration(t, "identity_test", "", nativePrivacyTOTPCaptureProfile)
}

type nativePrivacyTOTPWitness struct {
	tenant    identity.TenantID
	subject   identity.UserID
	canonical []byte
	createdAt time.Time
	secondAt  time.Time
}

// This seam seeds retained native metadata, not enrollment acceptance or a
// qualified lifecycle-tracked writer cohort. The existing public enrollment
// fixture requires its own live MFA-specific reauthentication, primary/CSRF,
// risk and cryptographic owner graph, unavailable from this pool+intent seam.
// Actual password-origin admission, capture, encryption and worker reads remain
// native; other contributor fixtures do not establish whole-export readiness.
func prepareNativePrivacyTOTPCapture(t *testing.T, ctx context.Context, pool *database.Pool, intent identity.PrivacyExportRequestCommand) (kernel.Contributor, nativePrivacyTOTPWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tenant, subject := intent.Binding.TenantID, intent.Binding.UserID
	const foreignTenant = "AAAAAAAAAAAAAAAAAAAABg"
	const foreignSubject = "AAAAAAAAAAAAAAAAAAAABQ"
	if string(tenant) == foreignTenant || string(subject) == foreignSubject {
		t.Fatal("TOTP fixture requires distinct foreign scope identifiers")
	}
	base := mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	history, err := (mfapg.FactorReferenceMigrationSource{Base: base, Version: 13}).Load(bounded)
	if err != nil {
		t.Fatal("load original native TOTP and shared factor-reference histories", err)
	}
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("begin native TOTP metadata fixture", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	for _, migration := range history {
		if _, err := tx.Exec(bounded, migration.UpSQL()); err != nil {
			t.Fatal("install unchanged native MFA migration", migration.Name(), err)
		}
	}
	for _, scope := range []struct{ tenant, subject string }{
		{string(tenant), string(subject)}, {string(tenant), foreignSubject}, {foreignTenant, string(subject)},
	} {
		if scope.tenant != string(tenant) || scope.subject != string(subject) {
			if tag, err := tx.Exec(bounded, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES($1,$2,'active',1)`, scope.tenant, scope.subject); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("seed distinct foreign fixture identity")
			}
		}
		command := nativePrivacyTOTPFixtureCommand(t, bounded, tx, scope.tenant, "identity.password.signup")
		if tag, err := tx.Exec(bounded, `INSERT INTO identity_mfa.factor_authorities
 (tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES($1,$2,1,0,$3,'identity.password.signup')`, scope.tenant, scope.subject, command); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("seed explicit known native factor authority")
		}
	}
	createdAt := time.Date(2026, 11, 1, 10, 20, 30, 123456000, time.UTC)
	secondAt := createdAt.Add(2*time.Hour + 654321*time.Microsecond)
	for _, row := range []struct {
		id, tenant, subject string
		state               int16
		created             time.Time
	}{
		{"AAAAAAAAAAAAAAAAAAAAAQ", string(tenant), string(subject), 1, createdAt},
		{"AAAAAAAAAAAAAAAAAAAAAg", string(tenant), string(subject), 3, secondAt},
		{"AAAAAAAAAAAAAAAAAAAAAw", foreignTenant, string(subject), 3, createdAt},
		{"AAAAAAAAAAAAAAAAAAAABA", string(tenant), foreignSubject, 3, secondAt},
	} {
		command := nativePrivacyTOTPFixtureCommand(t, bounded, tx, row.tenant, "identity.mfa.enable")
		nativePrivacyTOTPFixtureInsert(t, bounded, tx, row.tenant, row.subject, row.id, row.state, row.created, command)
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit FK-correct native metadata and trigger-created references", err)
	}
	// Independent public-schema oracle; no producer encoder or credential read.
	canonical, err := json.Marshal([]struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		CreatedAt string `json:"created_at"`
	}{
		{"AAAAAAAAAAAAAAAAAAAAAQ", "totp", createdAt.Format(time.RFC3339Nano)},
		{"AAAAAAAAAAAAAAAAAAAAAg", "totp", secondAt.Format(time.RFC3339Nano)},
	})
	if err != nil {
		t.Fatal("encode independently expected three-field TOTP projection", err)
	}
	return mfapg.NewTOTPPrivacyExportContributor(), nativePrivacyTOTPWitness{tenant: tenant, subject: subject, canonical: canonical, createdAt: createdAt, secondAt: secondAt}
}

func nativePrivacyTOTPFixtureCommand(t *testing.T, ctx context.Context, tx pgx.Tx, tenant, purpose string) []byte {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("fixture command identity entropy", err)
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal("fixture command identity representation", err)
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,$3,$4,1,decode('01','hex'))`, wire, tenant, purpose, bytes.Repeat([]byte{7}, 32)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed native fixture command claim")
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose)
 VALUES($1,$2,$3)`, wire, tenant, purpose); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed native fixture command reference")
	}
	return wire
}

func nativePrivacyTOTPFixtureInsert(t *testing.T, ctx context.Context, tx pgx.Tx, tenant, subject, id string, state int16, created time.Time, command []byte) {
	t.Helper()
	var structuralEnvelope []byte
	if state == 1 {
		// Structural stored bytes satisfy the pending-row constraint only. They
		// are not a usable authenticator secret or accepted encryption envelope.
		structuralEnvelope = []byte{1}
	}
	if tag, err := tx.Exec(ctx, `INSERT INTO identity_mfa.totp_factors
 (tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,
 issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at)
 VALUES($1,$2,$3,$4,1,1,'SHA1',8,30,0,'Fixture',$5,$6,'identity.mfa.enable',$7,$8)`,
		tenant, subject, id, state, structuralEnvelope, command, created, created.Add(5*time.Minute)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed exact native retained factor metadata")
	}
}

// Mutating the disposable live metadata after admission proves immutable
// capture, not native factor-update permission or lifecycle-writer acceptance.
func proveNativePrivacyTOTPCapture(t *testing.T, ctx context.Context, pool *database.Pool, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, exportID identity.PrivacyExportJobID, original nativePrivacyTOTPWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if original.tenant != intent.Binding.TenantID || original.subject != intent.Binding.UserID || len(original.canonical) == 0 {
		t.Fatal("TOTP capture witness does not bind the original privacy intent")
	}
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("begin post-admission live metadata fixture", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	tenant, subject := string(original.tenant), string(original.subject)
	var locked string
	if err := tx.QueryRow(bounded, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2
 AND status='active' FOR UPDATE`, tenant, subject).Scan(&locked); err != nil || locked != subject {
		t.Fatal("lock exact original TOTP fixture subject", err)
	}
	changed := original.secondAt.Add(time.Hour)
	if tag, err := tx.Exec(bounded, `UPDATE identity_mfa.totp_factors
 SET created_at=$4,enrollment_expires_at=$5,row_version=row_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=3 AND created_at=$6`,
		tenant, subject, "AAAAAAAAAAAAAAAAAAAAAg", changed, changed.Add(5*time.Minute), original.secondAt); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("change exact retained live TOTP creation metadata")
	}
	command := nativePrivacyTOTPFixtureCommand(t, bounded, tx, tenant, "identity.mfa.enable")
	nativePrivacyTOTPFixtureInsert(t, bounded, tx, tenant, subject, "AAAAAAAAAAAAAAAAAAAABw", 3, changed.Add(time.Minute), command)
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit later live metadata and newly retained factor", err)
	}
	var liveCount int
	var liveCreated time.Time
	if err := pool.Raw().QueryRow(bounded, `SELECT count(*),max(created_at)
 FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2`, tenant, subject).Scan(&liveCount, &liveCreated); err != nil || liveCount != 3 || !liveCreated.Equal(changed.Add(time.Minute)) {
		t.Fatal("live fixture did not retain the post-admission metadata changes", err)
	}
	store := nativePrivacyWorkerStore(t, pool, key)
	claim, err := kernel.NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("TOTP worker claim entropy", err)
	}
	job := kernel.PrivacyExportWorkerJobKey{TenantID: original.tenant, UserID: original.subject, ExportID: exportID}
	lease, err := store.Claim(bounded, job, claim)
	record, valid := lease.Record()
	if err != nil || !valid || record.Job != job || record.ClaimID != claim || record.Generation != 1 {
		t.Fatal("claim exact password-origin queued TOTP export", err)
	}
	snapshot := record.Snapshot.Record()
	if snapshot.ExportID != exportID || snapshot.TenantID != original.tenant || snapshot.SubjectID != original.subject || snapshot.CommandID != intent.Binding.CommandID {
		t.Fatal("TOTP worker reconstructed a different admitted export")
	}
	binding, selected := record.Snapshot.Contributor("identity/mfa")
	if !selected || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		t.Fatal("native TOTP producer did not capture its exact positive tracked staged cut")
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
	reader, err := kernel.NewPrivacyExportWorkerFragmentReader(store, kernel.PrivacyExportWorkerFragmentReaderConfig{
		WrappingKeyReference: "fresh-privacy-queue-test",
		WrappingKeys:         map[string][]byte{"fresh-privacy-queue-test": bytes.Repeat([]byte{80}, 32)},
	})
	if err != nil {
		t.Fatal("reopen original TOTP staged-fragment keyring", err)
	}
	for range 2 {
		var content bytes.Buffer
		fragment, err := reader.ReadStaged(bounded, lease, "identity/mfa", uint64(len(original.canonical)), &content)
		if err != nil || !bytes.Equal(content.Bytes(), original.canonical) || fragment != want {
			t.Fatal("TOTP worker substituted later/foreign metadata or changed the captured bytes and evidence", err)
		}
		if err := record.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(original.canonical))); err != nil {
			t.Fatal("captured TOTP metadata failed original authenticated fragment validation", err)
		}
		var rows []map[string]json.RawMessage
		if json.Unmarshal(content.Bytes(), &rows) != nil || len(rows) != 2 {
			t.Fatal("captured TOTP projection lost its exact original row count")
		}
		for _, row := range rows {
			if len(row) != 3 || row["id"] == nil || row["kind"] == nil || row["created_at"] == nil {
				t.Fatal("captured TOTP metadata escaped its strict three-field public allowlist")
			}
		}
	}
	for _, maximum := range []uint64{0, uint64(len(original.canonical) - 1)} {
		var denied bytes.Buffer
		fragment, err := reader.ReadStaged(bounded, lease, "identity/mfa", maximum, &denied)
		if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || denied.Len() != 0 {
			t.Fatal("TOTP staged reader disclosed bytes beyond a zero or too-tight budget")
		}
	}
}
