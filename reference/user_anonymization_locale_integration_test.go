//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationLocale(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, localePreferences: true, anonymizeLocalePreferences: true,
	}, true)
}

const referenceLocaleAnonymizationKeyVersion = 7

func configureReferenceLocaleAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceLocaleAnonymizationKeyVersion, [32]byte{0x71})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.LocalePreferences = &reference.UserAnonymizationLocalePreferenceConfig{
		CurrentKeyVersion: referenceLocaleAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceLocaleAnonymizationKeyVersion: key},
	}
}

func installReferenceLocaleAnonymizationIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected locale cleanup started without its concurrent index")
	}
	source, err := stores.UserAnonymizationLocalePreferenceMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationLocalePreferenceIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply locale's native concurrent index", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity_i18n.preference_updates_live_payload_subject_idx RENAME TO displaced_locale_index`); err != nil {
		t.Fatal("displace the physical index in the disposable fixture", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX identity_i18n.displaced_locale_index RENAME TO preference_updates_live_payload_subject_idx`); err != nil {
			t.Error("restore the disposable fixture index", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("a ledger entry without the physical locale index must not enable cleanup")
	}
}

type referenceLocaleAnonymization struct {
	store   *reference.LocalePreferenceService
	changes [2]i18n.PreferenceCommand
}

func prepareReferenceLocaleAnonymization(t *testing.T, ctx context.Context, features reference.FeatureSet, user organizationTestHuman) referenceLocaleAnonymization {
	t.Helper()
	csrf, err := session.ParseCSRFToken(user.csrf)
	if err != nil || len(user.cookies) != 1 {
		t.Fatal("missing original password-session credentials", err)
	}
	store, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: auth.NewBearerCredential(user.cookies[0].Value), CSRF: csrf})
	if err != nil {
		t.Fatal("bind ordinary locale preferences before enrolling MFA", err)
	}
	fixture := referenceLocaleAnonymization{store: store}
	for i, tag := range []string{"fi", "en"} {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		command := i18n.PreferenceCommand{Key: i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user.user}, CommandID: id,
			Locale: tag, ExpectedVersion: uint64(i), ConsentNoticeVersion: localePreferenceNotice}
		if result, err := store.SetPreference(ctx, command); err != nil || result.Version != uint64(i+1) || result.Locale != tag {
			t.Fatal("store the target's real locale history through Reference", err)
		}
		fixture.changes[i] = command
	}
	if original, err := store.SetPreference(ctx, fixture.changes[0]); err != nil || original.Locale != "fi" || original.Version != 1 {
		t.Fatal("ordinary retry before anonymization must still recover the first locale", err)
	}
	if current, err := store.GetPreference(ctx, fixture.changes[1].Key); err != nil || current.Locale != "en" || current.Version != 2 {
		t.Fatal("ordinary read before anonymization must see the current locale", err)
	}
	return fixture
}

func proveReferenceLocaleDoesNotUseMFASession(t *testing.T, ctx context.Context, features reference.FeatureSet, user organizationTestHuman, original i18n.PreferenceCommand) {
	t.Helper()
	csrf, err := session.ParseCSRFToken(user.csrf)
	if err != nil || len(user.cookies) != 1 {
		t.Fatal("missing original MFA-session credentials", err)
	}
	store, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: auth.NewBearerCredential(user.cookies[0].Value), CSRF: csrf})
	if err != nil {
		t.Fatal("bind a locale handle before testing its own authentication", err)
	}
	if value, err := store.GetPreference(ctx, original.Key); err == nil || value.Locale != "" {
		t.Fatal("a completed MFA session must not be interpreted as the ordinary locale session", err)
	}
	if value, err := store.SetPreference(ctx, original); err == nil || value.Locale != "" {
		t.Fatal("a completed MFA session must not recover or repeat a locale write", err)
	}
}

func (l referenceLocaleAnonymization) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, key identity.LifecycleAcknowledgementEvidenceKey) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationLocalePreferences()
	if err != nil {
		t.Fatal("initialized Reference locale contributor", err)
	}
	if got, err := worker.Contribute(ctx, scope, 1); err != nil || got.State != i18npg.PreferenceAnonymizationPending || !got.Held || got.Acknowledgement.Valid() {
		t.Fatal("held target must not generate a native locale acknowledgement", err)
	}
	if got, err := worker.AcknowledgementStatus(ctx, scope); !errors.Is(err, i18npg.ErrPreferenceAnonymizationCheckpointAbsent) || got.Valid() {
		t.Fatal("held target must not have durable locale evidence", err)
	}
	var before int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_i18n.preference_updates
 WHERE tenant_id=$1 AND subject_id=$2 AND locale IS NOT NULL AND NOT erased`, string(scope.TenantID), string(scope.UserID)).Scan(&before); err != nil || before != 2 {
		t.Fatal("hold changed the target's retained preference history", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's fixture hold", err)
	}
	if got, err := worker.Contribute(ctx, scope, 1); err != nil || got.State != i18npg.PreferenceAnonymizationPending || got.Held || got.Acknowledgement.Valid() {
		t.Fatal("one of two historical updates must be partial with no acknowledgement", err)
	}
	if got, err := worker.AcknowledgementStatus(ctx, scope); !errors.Is(err, i18npg.ErrPreferenceAnonymizationCheckpointAbsent) || got.Valid() {
		t.Fatal("partial cleanup must not have durable final evidence", err)
	}
	final, err := worker.Contribute(ctx, scope, 1)
	if err != nil || final.State != i18npg.PreferenceAnonymizationApplied || !final.Acknowledgement.Valid() {
		t.Fatal("final page did not return the store's native acknowledgement", err)
	}
	var durable []byte
	var command, event, prior, cursor string
	var erased, closed, pending bool
	err = f.pool.Raw().QueryRow(ctx, `SELECT p.acknowledgement,p.command_id,c.trigger_event_id,p.prior_checkpoint::text,p.erased_through_checkpoint::text,
 (SELECT count(*)=2 AND bool_and(h.erased AND h.locale IS NULL) FROM identity_i18n.preference_updates h
  WHERE h.tenant_id=p.tenant_id AND h.subject_id=p.subject_id AND h.command_id IN ($4,$5)),
 EXISTS(SELECT 1 FROM identity_i18n.preferences r WHERE r.tenant_id=p.tenant_id AND r.subject_id=p.subject_id
  AND r.closed AND r.locale='' AND r.checkpoint=p.checkpoint),
 u.privacy_disposition='anonymization-pending' AND p.privacy_epoch=c.privacy_epoch AND p.manifest_version=c.manifest_version
 FROM identity_i18n.user_anonymize_preferences p
 JOIN identity.user_anonymize_cascades c USING(tenant_id,cascade_id,generation)
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(p.tenant_id,p.subject_id)
 WHERE p.tenant_id=$1 AND p.cascade_id=$2 AND p.subject_id=$3 AND p.generation=1`,
		string(scope.TenantID), string(scope.CascadeID), string(scope.UserID), string(l.changes[0].CommandID), string(l.changes[1].CommandID)).
		Scan(&durable, &command, &event, &prior, &cursor, &erased, &closed, &pending)
	if err != nil || command != string(admitted.Binding.CommandID) || prior != "2" || cursor != prior || !erased || !closed || !pending {
		t.Fatal("native state did not erase exactly the target payloads and retain original custody", err)
	}
	verified, err := identity.ParseLifecycleAcknowledgementV1(durable, key)
	record := final.Acknowledgement.Record()
	if err != nil || verified.Record() != record || record.CascadeID != scope.CascadeID || record.Generation != scope.Generation ||
		record.ConsumerID != "identity/i18n" || record.EventID != event || record.CheckpointVersion != 3 || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("Reference did not return the exact signed store receipt for the original admission", err)
	}
	reopened, err := features.UserAnonymizationLocalePreferences()
	if err != nil {
		t.Fatal(err)
	}
	status, err := reopened.AcknowledgementStatus(ctx, scope)
	if err != nil || status.Record() != record {
		t.Fatal("reopened Reference handle did not read the original acknowledgement", err)
	}
	retry, err := reopened.Contribute(ctx, scope, 1)
	if err != nil || retry.State != final.State {
		t.Fatal("exact retry did not recover successfully", err)
	}
	wire, err := retry.Acknowledgement.MarshalBinary()
	if err != nil || !bytes.Equal(wire, durable) {
		t.Fatal("exact retry did not return the original wire receipt", err)
	}
	scope.Generation++
	if got, err := reopened.AcknowledgementStatus(ctx, scope); err == nil || got.Valid() {
		t.Fatal("another generation recovered this target's native evidence")
	}
	if got, err := l.store.SetPreference(ctx, l.changes[0]); err == nil || got.Locale != "" {
		t.Fatal("original user-session retry disclosed or recreated erased locale", err)
	}
}
