//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPreferenceExportJournalDeniesWithoutPrimaryWork(t *testing.T) {
	owner := NewPreferenceExportCutContributor()
	var noLease kernel.PrivacyExportJournalWork
	result, err := owner.ReadPrivacyExportJournal(t.Context(), noLease)
	if err == nil || result != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("locale owner without a primary worker invocation returned fragment custody")
	}
}

func TestPreferenceExportFragmentBindsTheActualRecordedCut(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, _, _ := preferenceFixture(t, ctx)
	const tenant = identity.TenantID("AQEBAQEBAQEBAQEBAQEBAQ")
	const user = identity.UserID("AgICAgICAgICAgICAgICAg")
	// This isolates the fragment projection, not export admission. The separate
	// test below commits the same historical layout through the native writer.
	preferenceExec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 VALUES('AQEBAQEBAQEBAQEBAQEBAQ','AgICAgICAgICAgICAgICAg','active',1);
 INSERT INTO identity_i18n.preferences(tenant_id,subject_id,locale,version,notice_version,checkpoint)
 VALUES('AQEBAQEBAQEBAQEBAQEBAQ','AgICAgICAgICAgICAgICAg','en',2,9,2);
 INSERT INTO identity_i18n.preference_updates(command_id,tenant_id,subject_id,locale,version,notice_version,checkpoint,generation,privacy_epoch,fingerprint)
 VALUES('fixture-locale-export-1','AQEBAQEBAQEBAQEBAQEBAQ','AgICAgICAgICAgICAgICAg','fi',1,7,1,1,1,decode(repeat('00',32),'hex')),
 ('fixture-locale-export-2','AQEBAQEBAQEBAQEBAQEBAQ','AgICAgICAgICAgICAgICAg','en',2,9,2,1,1,decode(repeat('00',32),'hex'));`)
	evidenceKey, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := func(scope identity.TenantID, position uint64, projection identity.PrivacyExportProjectionV1) identity.PrivacyExportSnapshotV1 {
		t.Helper()
		spec := identity.PrivacyExportSnapshotSpecV1{
			ExportID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: scope, SubjectID: user,
			CommandID: "AgICAgICAgICAgICAgICAg", IdentityVersion: 1, PrivacyEpoch: 1, LifecycleSequence: 1,
			RequestedAtMicroseconds: 1,
		}
		for _, owner := range identity.PrivacyExportContributorsV1() {
			cut := identity.PrivacyExportContributorCutV1{ContributorID: owner, ProjectionID: identity.PrivacyExportStagedSubjectV1, CheckpointPosition: 1}
			if owner == "identity/i18n" {
				cut.ProjectionID, cut.CheckpointPosition = projection, position
			}
			spec.Cuts = append(spec.Cuts, cut)
		}
		sealed, err := evidenceKey.SealSnapshotV1(spec)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	selected := snapshot(tenant, 2, identity.PrivacyExportSubjectJournalV1)
	got, content, err := readPreferenceExportFragment(ctx, pool.Raw(), selected, 512)
	if err != nil || got.Classification != identity.PrivacyExportFragmentData || selected.ValidateFragment(got, content, 512) != nil ||
		string(content) != `{"checkpoint":2,"consentNoticeVersion":7,"locale":"fi","version":1}` {
		t.Fatal("locale fragment failed exact native metadata or payload", err)
	}
	empty := snapshot(tenant, 1, identity.PrivacyExportSubjectJournalV1)
	got, content, err = readPreferenceExportFragment(ctx, pool.Raw(), empty, 512)
	if err != nil || got.Classification != identity.PrivacyExportFragmentNotApplicable || len(content) != 0 || got.ContentDigest != sha256.Sum256(nil) || empty.ValidateFragment(got, content, 512) != nil {
		t.Fatal("original empty cut did not retain the exact absence digest", err)
	}
	for _, check := range []struct {
		cut   identity.PrivacyExportSnapshotV1
		limit uint64
	}{
		{selected, 2},
		{snapshot(tenant, 4, identity.PrivacyExportSubjectJournalV1), 512},
		{snapshot(tenant, 2, identity.PrivacyExportStagedSubjectV1), 512},
		{snapshot("AgICAgICAgICAgICAgICAg", 1, identity.PrivacyExportSubjectJournalV1), 512},
	} {
		if got, content, err := readPreferenceExportFragment(ctx, pool.Raw(), check.cut, check.limit); err == nil || got != (identity.PrivacyExportFragmentV1{}) || len(content) != 0 {
			t.Fatal("unsupported cut, scope or size emitted a fragment")
		}
	}
}

func TestPreferenceExportProjectionKeepsTheExactHistoricalCut(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, c, credentials := preferenceFixture(t, ctx)
	store, err := NewPreferenceStore(pool, c, credentials)
	if err != nil {
		t.Fatal(err)
	}
	key := i18n.PreferenceKey{TenantID: "locale-tenant", SubjectID: "locale-user"}
	write := func(expected uint64, locale string) {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		value, err := store.SetPreference(ctx, i18n.PreferenceCommand{Key: key, ExpectedVersion: expected, Locale: locale, ConsentNoticeVersion: 7, CommandID: id})
		if err != nil || value.Version != expected+1 {
			t.Fatal("original authenticated mutation did not commit", err)
		}
	}
	cut := func(want uint64) {
		t.Helper()
		position, err := capturePreferenceExportPosition(ctx, pool.Raw(), key)
		if err != nil || position != want {
			t.Fatalf("capture: got %d, want %d: %v", position, want, err)
		}
	}
	cut(1)
	write(0, "fi")
	cut(2)
	write(1, "en")
	cut(3)

	empty, present, err := readPreferenceExportPosition(ctx, pool.Raw(), key, 1)
	if err != nil || present || empty != (i18n.Preference{}) {
		t.Fatal("empty historical position became current data", err)
	}
	for _, want := range []struct {
		position, version uint64
		locale            string
	}{{2, 1, "fi"}, {3, 2, "en"}} {
		got, present, err := readPreferenceExportPosition(ctx, pool.Raw(), key, want.position)
		if err != nil || !present || got != (i18n.Preference{TenantID: key.TenantID, SubjectID: key.SubjectID, Locale: want.locale, Version: want.version, ConsentNoticeVersion: 7}) {
			t.Fatalf("position %d failed exact projection: %v", want.position, err)
		}
	}
	assertDenied := func(scope i18n.PreferenceKey, position uint64) {
		t.Helper()
		got, present, err := readPreferenceExportPosition(ctx, pool.Raw(), scope, position)
		if err == nil || present || got != (i18n.Preference{}) {
			t.Fatalf("unavailable position %d returned data or proved absence", position)
		}
	}
	assertDenied(key, 0)
	assertDenied(key, 4)
	assertDenied(i18n.PreferenceKey{TenantID: "other", SubjectID: key.SubjectID}, 1)
	assertDenied(i18n.PreferenceKey{TenantID: key.TenantID, SubjectID: "unknown"}, 2)

	// An actual gap or closed lifecycle fence is not a proof of absence.
	preferenceExec(t, ctx, pool, `DELETE FROM identity_i18n.preference_updates WHERE tenant_id='locale-tenant' AND subject_id='locale-user' AND checkpoint=1`)
	assertDenied(key, 2)
	preferenceExec(t, ctx, pool, `UPDATE identity_i18n.preferences SET generation=2 WHERE tenant_id='locale-tenant' AND subject_id='locale-user'`)
	assertDenied(key, 3)
	if position, err := capturePreferenceExportPosition(ctx, pool.Raw(), key); position != 0 || !errors.As(err, new(i18n.PreferenceUnavailableError)) {
		t.Fatal("capture admitted a current position without its generation-matching history", err)
	}
	preferenceExec(t, ctx, pool, `UPDATE identity_i18n.preferences SET closed=true WHERE tenant_id='locale-tenant' AND subject_id='locale-user'`)
	assertDenied(key, 1)
	assertDenied(key, 3)
	if position, err := capturePreferenceExportPosition(ctx, pool.Raw(), key); position != 0 || !errors.As(err, new(i18n.PreferenceDeniedError)) {
		t.Fatal("closed projection admitted a new cut", err)
	}
}
