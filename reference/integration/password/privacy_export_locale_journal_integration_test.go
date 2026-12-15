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
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

type nativePrivacySessionWitness struct {
	canonical      []byte
	lastActivityAt time.Time
	expiresAt      time.Time
}

func captureNativePrivacySessionWitness(t *testing.T, ctx context.Context, pool *database.Pool, intent identity.PrivacyExportRequestCommand) nativePrivacySessionWitness {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := pool.Raw().Query(bounded, `SELECT session_id,record->>'IssuedAt',expires_at::text,record->>'LastActivityAt'
 FROM reauth_sessions.sessions WHERE tenant_id=$1 AND user_id=$2 ORDER BY session_id LIMIT 2`, string(intent.Binding.TenantID), string(intent.Binding.UserID))
	if err != nil {
		t.Fatal("read the original selected session allowlist", err)
	}
	defer rows.Close()
	var id, issued, expiry, activity string
	if !rows.Next() || rows.Scan(&id, &issued, &expiry, &activity) != nil || id != intent.SessionID {
		t.Fatal("session witness requires exactly the selected original fixture session")
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("session fixture partition contains another row or a read failure")
	}
	parse := func(raw, layout string) time.Time {
		at, err := time.Parse(layout, raw)
		if err != nil || at.IsZero() || at.UTC().Format(layout) != raw {
			t.Fatal("session witness timestamp is not canonical UTC", err)
		}
		return at.UTC()
	}
	createdAt := parse(issued, time.RFC3339Nano)
	expiresAt := parse(expiry, "2006-01-02T15:04:05.000000000Z")
	lastActivityAt := parse(activity, time.RFC3339Nano)
	if lastActivityAt.Before(createdAt) || !lastActivityAt.Before(expiresAt) {
		t.Fatal("original session witness has an invalid retained lifetime")
	}
	// This expected public projection is constructed independently of the
	// producer encoder and never reads the authentication or bearer envelope.
	canonical, err := json.Marshal([]struct {
		ID         string `json:"id"`
		CreatedAt  string `json:"created_at"`
		ExpiresAt  string `json:"expires_at"`
		LastSeenAt string `json:"last_seen_at"`
	}{{id, createdAt.Format(time.RFC3339Nano), expiresAt.Format(time.RFC3339Nano), lastActivityAt.Format(time.RFC3339Nano)}})
	if err != nil {
		t.Fatal("encode independently expected session allowlist", err)
	}
	return nativePrivacySessionWitness{canonical: canonical, lastActivityAt: lastActivityAt, expiresAt: expiresAt}
}

// The seeded owner history isolates archived worker reads. It does not claim
// authenticated preference-writing coverage; the password-origin export itself
// still enters through the existing native admission and queue fixture.
func prepareNativePrivacyLocaleJournal(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, subject identity.UserID) *i18npg.PreferenceExportCutContributor {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	history, err := (i18npg.PreferenceMigrationSource{Version: 430}).Load(bounded)
	if err != nil {
		t.Fatal("load native locale projection history", err)
	}
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("open native locale fixture transaction", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	for _, migration := range history {
		if _, err := tx.Exec(bounded, migration.UpSQL()); err != nil {
			t.Fatal("install native locale projection history", err)
		}
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("create archived locale fixture command ID", err)
	}
	if tag, err := tx.Exec(bounded, `INSERT INTO identity_i18n.preferences
 (tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,closed)
 VALUES($1,$2,$3,1,7,1,1,1,false)`, string(tenant), string(subject), "fi"); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("seed original native locale state", err)
	}
	fingerprint := sha256.Sum256([]byte("native-locale-fixture-fi"))
	if tag, err := tx.Exec(bounded, `INSERT INTO identity_i18n.preference_updates
 (command_id,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,command_generation,fingerprint)
 VALUES($1,$2,$3,$4,1,7,1,1,1,1,$5)`, string(command), string(tenant), string(subject), "fi", fingerprint[:]); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retain original native locale checkpoint", err)
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit original native locale history", err)
	}
	return i18npg.NewPreferenceExportCutContributor()
}

func proveNativePrivacyLocaleJournal(t *testing.T, ctx context.Context, pool *database.Pool, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, export identity.PrivacyExportJobID, registry *kernel.ContributorRegistry, originalSession nativePrivacySessionWitness, originalPasskey nativePrivacyPasskeyWitness, originalConsent nativePrivacyConsentWitness) {
	t.Helper()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := pool.Raw().Begin(bounded)
	if err != nil {
		t.Fatal("open later native locale fixture transaction", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_ = tx.Rollback(cleanup)
	}()
	tenant, subject := string(intent.Binding.TenantID), string(intent.Binding.UserID)
	var lockedSubject string
	if err := tx.QueryRow(bounded, `SELECT user_id FROM identity.users
 WHERE tenant_id=$1 AND user_id=$2 AND status='active' FOR UPDATE`, tenant, subject).Scan(&lockedSubject); err != nil || lockedSubject != subject {
		t.Fatal("lock exact locale fixture identity before advancing owner history", err)
	}
	if tag, err := tx.Exec(bounded, `UPDATE identity_i18n.preferences
 SET locale=$3,version=2,notice_version=9,checkpoint=2
 WHERE tenant_id=$1 AND subject_id=$2 AND locale=$4 AND version=1 AND notice_version=7
 AND checkpoint=1 AND generation=1 AND privacy_epoch=1 AND NOT closed`, tenant, subject, "en", "fi"); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("advance only the original locale fixture state", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("create later locale fixture command ID", err)
	}
	fingerprint := sha256.Sum256([]byte("native-locale-fixture-en"))
	if tag, err := tx.Exec(bounded, `INSERT INTO identity_i18n.preference_updates
 (command_id,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,command_generation,fingerprint)
 SELECT $1,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,1,$4
 FROM identity_i18n.preferences WHERE tenant_id=$2 AND subject_id=$3`, string(command), tenant, subject, fingerprint[:]); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("retain the later native locale checkpoint without replacing original history", err)
	}
	changedActivity := originalSession.lastActivityAt.Add(time.Microsecond)
	if len(originalSession.canonical) == 0 || !changedActivity.Before(originalSession.expiresAt) {
		t.Fatal("session witness cannot advance its last activity within the original lifetime")
	}
	var changed string
	if err := tx.QueryRow(bounded, `UPDATE reauth_sessions.sessions
 SET record=jsonb_set(record,'{LastActivityAt}',to_jsonb($4::text),false)
 WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND state='revoked'
 AND record->>'LastActivityAt'=$5 RETURNING record->>'LastActivityAt'`, tenant, subject, intent.SessionID,
		changedActivity.Format(time.RFC3339Nano), originalSession.lastActivityAt.Format(time.RFC3339Nano)).Scan(&changed); err != nil || changed != changedActivity.Format(time.RFC3339Nano) || changed == originalSession.lastActivityAt.Format(time.RFC3339Nano) {
		t.Fatal("change only the exact revoked fixture session's current activity", err)
	}
	if err := tx.Commit(bounded); err != nil {
		t.Fatal("commit later native locale history", err)
	}
	advanceNativePrivacyPasskeyFixture(t, bounded, pool, intent.Binding.TenantID, intent.Binding.UserID, originalPasskey)
	advanceNativePrivacyConsentFixture(t, bounded, pool, intent.Binding.TenantID, intent.Binding.UserID, originalConsent)
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if tag, err := pool.Raw().Exec(cleanup, `UPDATE reauth_sessions.sessions
 SET record=jsonb_set(record,'{LastActivityAt}',to_jsonb($4::text),false)
 WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND state='revoked'
 AND record->>'LastActivityAt'=$5`, tenant, subject, intent.SessionID,
			originalSession.lastActivityAt.Format(time.RFC3339Nano), changedActivity.Format(time.RFC3339Nano)); err != nil || tag.RowsAffected() != 1 {
			t.Error("restore only the exact fixture session's changed activity", err)
		}
	}()
	var currentActivity string
	if err := pool.Raw().QueryRow(bounded, `SELECT record->>'LastActivityAt' FROM reauth_sessions.sessions
 WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3`, tenant, subject, intent.SessionID).Scan(&currentActivity); err != nil || currentActivity != changedActivity.Format(time.RFC3339Nano) {
		t.Fatal("current fixture session did not retain the changed activity", err)
	}
	var currentLocale, currentVersion, currentNotice, currentCheckpoint string
	if err := pool.Raw().QueryRow(bounded, `SELECT locale,version::text,notice_version::text,checkpoint::text
 FROM identity_i18n.preferences WHERE tenant_id=$1 AND subject_id=$2`, tenant, subject).Scan(&currentLocale, &currentVersion, &currentNotice, &currentCheckpoint); err != nil || currentLocale != "en" || currentVersion != "2" || currentNotice != "9" || currentCheckpoint != "2" {
		t.Fatal("later current locale did not differ from the captured history", err)
	}

	store := nativePrivacyWorkerStore(t, pool, key)
	claim, err := kernel.NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("create native locale worker claim", err)
	}
	job := kernel.PrivacyExportWorkerJobKey{TenantID: intent.Binding.TenantID, UserID: intent.Binding.UserID, ExportID: export}
	lease, err := store.Claim(bounded, job, claim)
	record, valid := lease.Record()
	if err != nil || !valid || record.Job != job || record.ClaimID != claim || record.Generation != 1 {
		t.Fatal("claim the exact password-origin queued locale export", err)
	}
	snapshot := record.Snapshot.Record()
	if snapshot.ExportID != export || snapshot.TenantID != intent.Binding.TenantID || snapshot.SubjectID != intent.Binding.UserID || snapshot.CommandID != intent.Binding.CommandID {
		t.Fatal("locale worker reconstructed a different admitted export scope")
	}
	binding, selected := record.Snapshot.Contributor("identity/i18n")
	// The native V1 projection reserves position 1 for the empty state, so the
	// first retained preference checkpoint must be exported at position 2.
	if !selected || binding.ProjectionID != identity.PrivacyExportSubjectJournalV1 || binding.Checkpoint.Position != 2 {
		t.Fatal("native locale owner did not capture its first nonempty archived checkpoint")
	}
	const expected = `{"checkpoint":2,"consentNoticeVersion":7,"locale":"fi","version":1}`
	want := identity.PrivacyExportFragmentV1{
		ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
		CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch,
		EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
		ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
		ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
		RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint,
		SchemaMajor: 1, Classification: identity.PrivacyExportFragmentData,
		ContentLength: uint64(len(expected)), ContentDigest: sha256.Sum256([]byte(expected)),
	}
	var sink bytes.Buffer
	fragment, err := store.ReadJournal(bounded, lease, registry, "identity/i18n", uint64(len(expected)), &sink)
	if err != nil || sink.String() != expected || fragment != want {
		t.Fatal("native locale worker substituted current state or changed original fragment evidence", err)
	}
	if err := record.Snapshot.ValidateFragment(fragment, sink.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("native locale journal output failed the authenticated snapshot contract", err)
	}
	var tooSmall bytes.Buffer
	fragment, err = store.ReadJournal(bounded, lease, registry, "identity/i18n", uint64(len(expected)-1), &tooSmall)
	if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || tooSmall.Len() != 0 {
		t.Fatal("native locale journal exceeded its private staging byte limit", err)
	}

	sessionBinding, selected := record.Snapshot.Contributor("identity/session")
	if !selected || sessionBinding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || sessionBinding.Checkpoint.Position == 0 {
		t.Fatal("real session owner did not capture a positive tracked staged checkpoint")
	}
	reader, err := kernel.NewPrivacyExportWorkerFragmentReader(store, kernel.PrivacyExportWorkerFragmentReaderConfig{
		WrappingKeyReference: "fresh-privacy-queue-test",
		WrappingKeys:         map[string][]byte{"fresh-privacy-queue-test": bytes.Repeat([]byte{80}, 32)},
	})
	if err != nil {
		t.Fatal("reopen the actual admission session keyring", err)
	}
	sessionWant := identity.PrivacyExportFragmentV1{
		ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
		CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch,
		EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
		ContributorID: sessionBinding.ContributorID, ContractMajor: sessionBinding.ContractMajor, ContractMinor: sessionBinding.ContractMinor,
		ProjectionID: sessionBinding.ProjectionID, ScopeKeyDigest: sessionBinding.ScopeKeyDigest,
		RequestedCheckpoint: sessionBinding.Checkpoint, ObservedCheckpoint: sessionBinding.Checkpoint,
		SchemaMajor: 1, Classification: identity.PrivacyExportFragmentData,
		ContentLength: uint64(len(originalSession.canonical)), ContentDigest: sha256.Sum256(originalSession.canonical),
	}
	var sessionContent bytes.Buffer
	sessionFragment, err := reader.ReadStaged(bounded, lease, "identity/session", uint64(len(originalSession.canonical)), &sessionContent)
	if err != nil || !bytes.Equal(sessionContent.Bytes(), originalSession.canonical) || sessionFragment != sessionWant {
		t.Fatal("session worker substituted changed current state or different original cut evidence", err)
	}
	if err := record.Snapshot.ValidateFragment(sessionFragment, sessionContent.Bytes(), uint64(len(originalSession.canonical))); err != nil {
		t.Fatal("staged session output failed its original authenticated scope and digest", err)
	}
	proveNativePrivacyPartitionedSessions(t, bounded, reader, lease, intent, sessionFragment, sessionContent.Bytes())
	for _, maximum := range []uint64{0, uint64(len(originalSession.canonical) - 1)} {
		var denied bytes.Buffer
		fragment, err := reader.ReadStaged(bounded, lease, "identity/session", maximum, &denied)
		if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || denied.Len() != 0 {
			t.Fatal("staged session reader admitted a zero or too-tight byte ceiling", err)
		}
	}
	var wrongProjection bytes.Buffer
	if fragment, err := reader.ReadStaged(bounded, lease, "identity/i18n", uint64(len(originalSession.canonical)), &wrongProjection); err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || wrongProjection.Len() != 0 {
		t.Fatal("staged session reader treated the locale journal as a staged projection", err)
	}
	proveNativePrivacyPasskeyJournal(t, bounded, reader, lease, originalPasskey)
	proveNativePrivacyConsentJournal(t, bounded, reader, lease, originalConsent)
}
