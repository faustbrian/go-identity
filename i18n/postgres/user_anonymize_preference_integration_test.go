//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUserAnonymizePreferenceNativeErasesRetainedLocalesAndAcknowledgesOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, config, credentials := preferenceFixture(t, ctx)
	store, err := NewPreferenceStore(pool, config, credentials)
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	var originals []i18n.PreferenceCommand
	for index, locale := range []string{"fi", "en", "fi"} {
		id, _ := identity.NewCommandID()
		command := i18n.PreferenceCommand{Key: key, ExpectedVersion: uint64(index), Locale: locale, ConsentNoticeVersion: 7, CommandID: id}
		if _, err := store.SetPreference(ctx, command); err != nil {
			t.Fatal("commit the actual ordinary locale update", err)
		}
		originals = append(originals, command)
	}
	workerConfig := preferenceAnonymizationConfig(t)
	scope := preferenceAnonymizationAdmission(t, ctx, pool, key, originals[0].CommandID, workerConfig)
	installPreferenceAnonymization(t, ctx, pool)
	// Foreign subjects and the same subject in a different tenant must not be
	// selected by either current-payload or retained-history cleanup.
	preferenceExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('locale-tenant','neighbor','active',1),('other-tenant','locale-user','active',1);
 INSERT INTO identity_i18n.preferences(tenant_id,subject_id,locale,version,notice_version,checkpoint)
 VALUES('locale-tenant','neighbor','en',1,7,1),('other-tenant','locale-user','fi',1,7,1);
 INSERT INTO identity_i18n.preference_updates(command_id,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,fingerprint)
 VALUES('neighbor-command','locale-tenant','neighbor','en',1,7,1,1,1,decode(repeat('01',32),'hex')),
 ('other-tenant-command','other-tenant','locale-user','fi',1,7,1,1,1,decode(repeat('02',32),'hex'));`)
	worker, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	readHistory := func() string {
		t.Helper()
		var digest string
		if err := pool.Raw().QueryRow(ctx, `SELECT md5(
 COALESCE((SELECT jsonb_agg(to_jsonb(p)-ARRAY['locale','erased'] ORDER BY p.command_id)::text FROM identity_i18n.preference_updates p),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.tenant_id,j.purpose,j.command_id)::text FROM identity.commands j),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id)::text FROM identity.identity_command_id_claims c),''))`).Scan(&digest); err != nil {
			t.Fatal("read exact immutable ordinary command and retained-update custody", err)
		}
		return digest
	}
	originalHistory := readHistory()
	assertCounts := func(payloads, acknowledgements int) {
		t.Helper()
		var remaining, ackCount int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2 AND NOT erased),
 (SELECT count(*) FROM identity_i18n.user_anonymize_preferences WHERE tenant_id=$1 AND cascade_id=$3 AND acknowledgement IS NOT NULL)`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID)).Scan(&remaining, &ackCount); err != nil || remaining != payloads || ackCount != acknowledgements {
			t.Fatal("wrong retained-payload or acknowledgement count", remaining, ackCount, err)
		}
	}
	assertCursor := func(want string, rows int) {
		t.Helper()
		var cursor string
		var retained int
		if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(max(erased_through_checkpoint),0)::text,count(*)
 FROM identity_i18n.user_anonymize_preferences WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, string(scope.TenantID), string(scope.CascadeID)).Scan(&cursor, &retained); err != nil || cursor != want || retained != rows {
			t.Fatal("incorrect durable erasure seek cursor", err)
		}
	}
	held, err := worker.Contribute(ctx, scope, 1)
	if err != nil || held.State != PreferenceAnonymizationPending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("live lawful hold must retain locale payloads without acknowledging", err)
	}
	assertCounts(3, 0)
	assertCursor("0", 0)
	var heldLocale string
	var heldClosed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT locale,closed FROM identity_i18n.preferences WHERE tenant_id='locale-tenant' AND subject_id='locale-user'`).Scan(&heldLocale, &heldClosed); err != nil || heldLocale != "fi" || heldClosed {
		t.Fatal("hold erased or closed the retained current locale", err)
	}
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='locale-tenant' AND user_id='locale-user'`)
	preferenceAnonymizationCloseProbe(t, ctx, pool, worker, scope)
	for _, wrong := range []kernel.UserAnonymizeCascadeScope{
		{TenantID: scope.TenantID, UserID: scope.UserID, CascadeID: scope.CascadeID, Generation: 2},
		{TenantID: scope.TenantID, UserID: "neighbor", CascadeID: scope.CascadeID, Generation: 1},
		{TenantID: "other-tenant", UserID: scope.UserID, CascadeID: scope.CascadeID, Generation: 1},
	} {
		if got, err := worker.Contribute(ctx, wrong, 1); err == nil || got.Acknowledgement.Valid() {
			t.Fatal("unadmitted scope acknowledged locale erasure", err)
		}
	}
	for _, edit := range []func(*UserAnonymizePreferenceConfig){
		func(c *UserAnonymizePreferenceConfig) { c.ConsumerContract.Version++ },
		func(c *UserAnonymizePreferenceConfig) { c.ConsumerContract.Fingerprint[0]++ },
		func(c *UserAnonymizePreferenceConfig) { c.RetentionPolicyVersion++ },
	} {
		wrong := workerConfig
		edit(&wrong)
		other, err := NewUserAnonymizePreferenceContributor(pool, wrong)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := other.Contribute(ctx, scope, 1); err == nil || got.Acknowledgement.Valid() {
			t.Fatal("unfrozen consumer or retention policy acknowledged", err)
		}
	}
	// Caller-owned work stages both payload changes and checkpoint. A later
	// rollback must preserve every original locale and prove no completion.
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := worker.stage(ctx, tx, scope, 8)
	if err != nil || staged.State != PreferenceAnonymizationApplied || !staged.Acknowledgement.Valid() {
		_ = tx.Rollback(ctx)
		t.Fatal("complete provisional mutation/checkpoint unavailable", err)
	}
	var stagedCursor string
	if err := tx.QueryRow(ctx, `SELECT erased_through_checkpoint::text FROM identity_i18n.user_anonymize_preferences WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&stagedCursor); err != nil || stagedCursor != "3" {
		_ = tx.Rollback(ctx)
		t.Fatal("final staged mutation did not exhaust the exact original upper cut", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertCounts(3, 0)
	assertCursor("0", 0)
	if ack, err := worker.Status(ctx, scope); !errors.Is(err, ErrPreferenceAnonymizationCheckpointAbsent) || ack.Valid() {
		t.Fatal("rolled-back final mutation became historical completion", err)
	}
	partial, err := worker.Contribute(ctx, scope, 1)
	if err != nil || partial.State != PreferenceAnonymizationPending || partial.Held || partial.Acknowledgement.Valid() {
		t.Fatal("partial batch falsely acknowledged completion", err)
	}
	assertCounts(2, 0)
	assertCursor("1", 1)
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id='locale-tenant' AND user_id='locale-user'`)
	if got, err := worker.Contribute(ctx, scope, 8); err != nil || got.State != PreferenceAnonymizationPending || !got.Held || got.Acknowledgement.Valid() {
		t.Fatal("newly placed hold advanced or acknowledged an existing partial cursor", err)
	}
	assertCounts(2, 0)
	assertCursor("1", 1)
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='locale-tenant' AND user_id='locale-user'`)
	// Cursor progress is monotonic, CAS-bound and protected against overflow.
	for _, statement := range []struct {
		sql  string
		args []any
		cas  bool
	}{
		{advanceUserAnonymizePreferenceCursorSQL, []any{string(scope.TenantID), string(scope.CascadeID), "1", "0", "2"}, true},
		{`UPDATE identity_i18n.user_anonymize_preferences SET erased_through_checkpoint=0 WHERE tenant_id=$1 AND cascade_id=$2`, []any{string(scope.TenantID), string(scope.CascadeID)}, false},
		{`UPDATE identity_i18n.user_anonymize_preferences SET erased_through_checkpoint=18446744073709551615 WHERE tenant_id=$1 AND cascade_id=$2`, []any{string(scope.TenantID), string(scope.CascadeID)}, false},
	} {
		probe, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tag, callErr := probe.Exec(ctx, statement.sql, statement.args...)
		if statement.cas {
			if callErr != nil || tag.RowsAffected() != 0 {
				_ = probe.Rollback(ctx)
				t.Fatal("stale cursor advanced durable progress", callErr)
			}
		} else if failure, ok := errors.AsType[*pgconn.PgError](callErr); !ok || failure.Code != "23514" {
			_ = probe.Rollback(ctx)
			t.Fatal("regressing or overflowing cursor was not rejected by storage")
		}
		if err := probe.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// A removed retained tail is not proof that the original upper cut was
	// erased. Both this fault and the attempted batch remain rollback-local.
	missingTail, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missingTail.Exec(ctx, `DELETE FROM identity_i18n.preference_updates WHERE tenant_id=$1 AND subject_id=$2 AND checkpoint=3`, string(scope.TenantID), string(scope.UserID)); err != nil {
		_ = missingTail.Rollback(ctx)
		t.Fatal(err)
	}
	if got, err := worker.stage(ctx, missingTail, scope, 8); err == nil || got.Acknowledgement.Valid() {
		_ = missingTail.Rollback(ctx)
		t.Fatal("an absent original history tail fabricated completed cursor custody")
	}
	if err := missingTail.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertCounts(2, 0)
	assertCursor("1", 1)
	rolledBackFinal, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.stage(ctx, rolledBackFinal, scope, 8); err != nil || !got.Acknowledgement.Valid() {
		_ = rolledBackFinal.Rollback(ctx)
		t.Fatal("final seek batch could not stage from its durable partial cursor", err)
	}
	if err := rolledBackFinal.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertCounts(2, 0)
	assertCursor("1", 1)
	if ack, err := worker.Status(ctx, scope); !errors.Is(err, ErrPreferenceAnonymizationCheckpointAbsent) || ack.Valid() {
		t.Fatal("partial progress became durable completion", err)
	}
	worker.commit = func(call context.Context, tx pgx.Tx) error {
		if err := tx.Commit(call); err != nil {
			return err
		}
		return ErrPreferenceAnonymizationOutcomeUnknown
	}
	unknown, err := worker.Contribute(ctx, scope, 8)
	if !errors.Is(err, ErrPreferenceAnonymizationOutcomeUnknown) || unknown.State != PreferenceAnonymizationOutcomeUnknown || unknown.Acknowledgement.Valid() {
		t.Fatal("lost final commit acknowledgement became a completed result", err)
	}
	assertCounts(0, 1)
	assertCursor("3", 1)
	reconciled, err := worker.Status(ctx, scope)
	if err != nil || !reconciled.Valid() {
		t.Fatal("unknown commit could not recover its actual durable original checkpoint", err)
	}
	worker, err = NewUserAnonymizePreferenceContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := worker.Contribute(ctx, scope, 8)
	if err != nil || completed.State != PreferenceAnonymizationApplied || !completed.Acknowledgement.Valid() {
		t.Fatal("final batch failed native completion", err)
	}
	if completed.Acknowledgement.Record() != reconciled.Record() {
		t.Fatal("exact retry re-executed an already committed unknown final mutation")
	}
	terminalProbe, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, terminalErr := terminalProbe.Exec(ctx, `UPDATE identity_i18n.user_anonymize_preferences SET erased_through_checkpoint=2 WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID))
	if failure, ok := errors.AsType[*pgconn.PgError](terminalErr); !ok || failure.Code != "23514" {
		_ = terminalProbe.Rollback(ctx)
		t.Fatal("completed cursor escaped the existing immutable-checkpoint guard")
	}
	if err := terminalProbe.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	ack := completed.Acknowledgement.Record()
	if ack.CascadeID != scope.CascadeID || ack.Generation != scope.Generation || ack.ConsumerID != "identity/i18n" ||
		ack.ContractVersion != workerConfig.ConsumerContract.Version || ack.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		ack.EventSchemaMajor != 1 || ack.Status != identity.LifecycleAcknowledgementApplied || ack.CheckpointVersion != 4 || ack.MutationVersion != 4 || ack.EvidenceKeyVersion != 5 {
		t.Fatal("final acknowledgement lost its exact native checkpoint binding")
	}
	assertCounts(0, 1)
	repeated, err := worker.Contribute(ctx, scope, 1)
	if err != nil || repeated.State != completed.State || repeated.Acknowledgement.Record() != ack {
		t.Fatal("exact retry changed original completion", err)
	}
	// A hold placed after the acknowledgement never hides it.
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1 WHERE tenant_id='locale-tenant' AND user_id='locale-user'`)
	heldRepeat, err := worker.Contribute(ctx, scope, 1)
	if err != nil || heldRepeat.State != completed.State || heldRepeat.Held || heldRepeat.Acknowledgement.Record() != ack {
		t.Fatal("a hold after the acknowledgement hid the committed completion", err)
	}
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='locale-tenant' AND user_id='locale-user'`)
	rotated, _ := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{6})
	workerConfig.CurrentKeyVersion = 6
	workerConfig.RetainedKeys[6] = rotated
	restarted, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	if found, err := restarted.Status(ctx, scope); err != nil || found.Record() != ack {
		t.Fatal("fresh owner did not authenticate the retained original key", err)
	}
	workerConfig.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{6: rotated}
	missingOriginalKey, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	if found, err := missingOriginalKey.Status(ctx, scope); err == nil || found.Valid() {
		t.Fatal("current rotated key substituted for the original evidence key")
	}
	var retained, foreign int
	var closed bool
	var locale, originalEvent string
	if err := pool.Raw().QueryRow(ctx, `SELECT p.closed,p.locale,
 (SELECT count(*) FROM identity_i18n.preference_updates WHERE tenant_id=p.tenant_id AND subject_id=p.subject_id AND erased AND locale IS NULL AND octet_length(fingerprint)=32),
 (SELECT count(*) FROM identity_i18n.preference_updates WHERE NOT(tenant_id=p.tenant_id AND subject_id=p.subject_id) AND NOT erased AND locale IS NOT NULL),
 (SELECT trigger_event_id FROM identity.user_anonymize_cascades WHERE tenant_id=p.tenant_id AND cascade_id=$3)
 FROM identity_i18n.preferences p WHERE p.tenant_id=$1 AND p.subject_id=$2`, string(scope.TenantID), string(scope.UserID), string(scope.CascadeID)).Scan(&closed, &locale, &retained, &foreign, &originalEvent); err != nil || !closed || locale != "" || retained != 3 || foreign != 2 || ack.EventID != originalEvent {
		t.Fatal("erasure lost structural history, touched foreign data or acknowledged another event", err)
	}
	for _, original := range originals {
		if got, err := store.SetPreference(ctx, original); err == nil || got != (i18n.Preference{}) {
			t.Fatal("ordinary replay disclosed erased locale", err)
		}
		var exists bool
		if err := pool.Raw().QueryRow(ctx, preferenceRecoverySQL, string(original.CommandID)).Scan(&exists); err != nil || !exists {
			t.Fatal("erased payload was mistaken for a rolled-back original update", err)
		}
	}
	if got, err := store.GetPreference(ctx, key); err == nil || got != (i18n.Preference{}) {
		t.Fatal("current read disclosed erased locale", err)
	}
	if got, present, err := readPreferenceExportPosition(ctx, pool.Raw(), key, 2); err == nil || present || got != (i18n.Preference{}) {
		t.Fatal("historical export disclosed erased locale or proved absence", err)
	}
	if readHistory() != originalHistory {
		t.Fatal("locale erasure rewrote original command, fingerprint, version or effect custody")
	}
}

func preferenceAnonymizationCloseProbe(t *testing.T, ctx context.Context, pool *database.Pool, worker *UserAnonymizePreferenceContributor, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	for _, test := range []struct {
		sql, constraint string
	}{
		{`UPDATE identity_i18n.preferences SET locale='',closed=false WHERE tenant_id=$1 AND subject_id=$2`, "preferences_anonymization_state_check"},
		{`UPDATE identity_i18n.preferences SET checkpoint=2 WHERE tenant_id=$1 AND subject_id=$2`, "preferences_check"},
	} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, worker.selection); err != nil {
			t.Fatal("lock exact admission for invariant proof", err)
		}
		_, err = tx.Exec(ctx, test.sql, string(scope.TenantID), string(scope.UserID))
		failure, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || failure.Code != "23514" || failure.ConstraintName != test.constraint {
			t.Fatal("schema cutover failed to enforce the named locale-state or retained checkpoint invariant")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, worker.selection); err != nil {
		t.Fatal("lock exact native admission for the close probe", err)
	}
	if _, err := tx.Exec(ctx, closeUserAnonymizePreferenceSQL, string(scope.TenantID), string(scope.UserID), "4"); err != nil {
		if failure, ok := errors.AsType[*pgconn.PgError](err); ok {
			t.Fatalf("current preference close SQLSTATE=%s constraint=%s", failure.Code, failure.ConstraintName)
		}
		t.Fatal("current preference close failed without a PostgreSQL constraint result")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestUserAnonymizePreferenceNativeProvesAbsentWithoutInventingPreference(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, config, credentials := preferenceFixture(t, ctx)
	store, err := NewPreferenceStore(pool, config, credentials)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewCommandID()
	if _, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}, Locale: "fi", ConsentNoticeVersion: 7, CommandID: id}); err != nil {
		t.Fatal("the fixture needs a genuine committed command, not invented history", err)
	}
	preferenceExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('locale-tenant','no-preference','active',1)`)
	workerConfig := preferenceAnonymizationConfig(t)
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "no-preference"}
	scope := preferenceAnonymizationAdmission(t, ctx, pool, key, id, workerConfig)
	installPreferenceAnonymization(t, ctx, pool)
	worker, err := NewUserAnonymizePreferenceContributor(pool, workerConfig)
	if err != nil {
		t.Fatal(err)
	}
	held, err := worker.Contribute(ctx, scope, 1)
	if err != nil || held.State != PreferenceAnonymizationPending || !held.Held || held.Acknowledgement.Valid() {
		t.Fatal("held absence cannot prove applicability", err)
	}
	preferenceExec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='locale-tenant' AND user_id='no-preference'`)
	first, err := worker.Contribute(ctx, scope, 1)
	if err != nil || first.State != PreferenceAnonymizationNotApplicable || !first.Acknowledgement.Valid() || first.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("unheld exact absence did not persist its sole canonical acknowledgement", err)
	}
	second, err := worker.Contribute(ctx, scope, 8)
	if err != nil || second.State != first.State || second.Acknowledgement.Record() != first.Acknowledgement.Record() {
		t.Fatal("exact absent retry changed its original evidence", err)
	}
	var targetRows, untouched int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_i18n.preferences WHERE tenant_id='locale-tenant' AND subject_id='no-preference'),
 (SELECT count(*) FROM identity_i18n.preferences WHERE tenant_id='locale-tenant' AND subject_id='locale-user' AND NOT closed AND locale='fi')`).Scan(&targetRows, &untouched); err != nil || targetRows != 0 || untouched != 1 {
		t.Fatal("proved absence invented a preference or changed an unrelated subject", err)
	}
	wrong := scope
	wrong.UserID = "locale-user"
	if ack, err := worker.Status(ctx, wrong); !errors.Is(err, ErrPreferenceAnonymizationCheckpointAbsent) || ack.Valid() {
		t.Fatal("historic status crossed its original subject", err)
	}
}

func installPreferenceAnonymization(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	history, err := (UserAnonymizePreferenceMigrationSource{AddVersion: 600, ValidateVersion: 601, CutoverVersion: 602, IndexVersion: 603}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install preference erasure history", err)
		}
	}
}

func preferenceAnonymizationConfig(t *testing.T) UserAnonymizePreferenceConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizePreferenceConfig{MaximumDuration: 3 * time.Second,
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// Only lifecycle admission is fixture-owned. The personal payloads, command
// history, fingerprints and ordinary replay above come from the real writer.
func preferenceAnonymizationAdmission(t *testing.T, ctx context.Context, pool *database.Pool, key i18n.PreferenceKey, original identity.CommandID, config UserAnonymizePreferenceConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native pending-cascade admission", err)
			}
		}
	}
	id, _ := identity.NewCommandID()
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	prior, _ := base64.RawURLEncoding.DecodeString(string(original))
	cascade, _ := identity.NewCascadeID()
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id))
	event := sha256.Sum256(frame)
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, prior}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, prior}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id=$1 AND user_id=$2`, []any{string(key.TenantID), string(key.SubjectID)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{string(key.TenantID), string(key.SubjectID), string(cascade), command, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,0,'identity/i18n',1,$3)`, []any{string(key.TenantID), string(cascade), config.ConsumerContract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed exact primary lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: key.TenantID, UserID: key.SubjectID, CascadeID: cascade, Generation: 1}
}
