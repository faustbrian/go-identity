//go:build integration

package postgres

import (
	"context"
	"encoding/hex"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Select the retained artifact through the same PostgreSQL transaction that
// will be owned by download issuance. Use the already committed real queue,
// seal and publication; no worker lease or object ID is a selector input.
func provePrivacyDownloadReadySelection(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal, publishedAt time.Time) {
	t.Helper()
	sealed, _ := seal.Record()
	original, _ := lease.Record()
	t.Run("observe exact private ciphertext before protected spending", func(t *testing.T) {
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		observed, err := ObservePrivacyDownloadArchive(call, pool, store.config.EvidenceKeys, original.Job, original.Generation)
		if err != nil {
			t.Fatal("observe the exact published ciphertext", err)
		}
		object, ciphertext, ok := observed.StorageBinding()
		if !ok || object != sealed.Reservation.ObjectID || ciphertext != sealed.Ciphertext || observed.Manifest().Record().Digest != sealed.ManifestDigest {
			t.Fatal("private storage observation did not retain the sealed object and receipt")
		}
		plaintext, ok := observed.PlaintextBinding()
		if !ok || plaintext.MaximumBytes != original.MaximumBytes || plaintext.Manifest.Record().Digest != sealed.ManifestDigest ||
			!reflect.DeepEqual(plaintext.Snapshot.Record(), original.Snapshot.Record()) {
			t.Fatal("trusted decryption metadata did not match the authenticated original snapshot and admission bound")
		}
		if stale, err := ObservePrivacyDownloadArchive(call, pool, store.config.EvidenceKeys, original.Job, original.Generation+1); err == nil || stale.Manifest().Valid() {
			t.Fatal("a substituted generation yielded a private artifact", err)
		}
	})
	t.Run("resolve the current published generation without a caller supplied selector", func(t *testing.T) {
		observed, generation, err := ObserveCurrentPrivacyDownloadArchive(ctx, pool, store.config.EvidenceKeys, original.Job)
		if err != nil || generation != original.Generation || observed.Manifest().Record().Digest != sealed.ManifestDigest {
			t.Fatal("current native custody did not resolve the primary generation", err)
		}
		legacy, err := ObservePrivacyDownloadArchive(ctx, pool, store.config.EvidenceKeys, original.Job, 0)
		if err == nil || legacy.Manifest().Valid() {
			t.Fatal("legacy explicit generation silently adopted the current-publication profile", err)
		}
		foreign := original.Job
		wrong, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		foreign.UserID = identity.UserID(wrong)
		denied, generation, err := ObserveCurrentPrivacyDownloadArchive(ctx, pool, store.config.EvidenceKeys, foreign)
		if err == nil || generation != 0 || denied.Manifest().Valid() {
			t.Fatal("foreign subject obtained current generation or ready metadata", err)
		}
	})
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign ready-artifact scope setup", err)
	}
	for _, variant := range []struct {
		name   string
		change func(*testing.T, pgx.Tx, *PrivacyExportWorkerJobKey, *uint64)
		deny   bool
	}{
		{name: "original ready publication"},
		{name: "different export generation", deny: true, change: func(_ *testing.T, _ pgx.Tx, _ *PrivacyExportWorkerJobKey, generation *uint64) { *generation++ }},
		{name: "different subject", deny: true, change: func(_ *testing.T, _ pgx.Tx, key *PrivacyExportWorkerJobKey, _ *uint64) {
			key.UserID = identity.UserID(other)
		}},
		{name: "different tenant", deny: true, change: func(_ *testing.T, _ pgx.Tx, key *PrivacyExportWorkerJobKey, _ *uint64) {
			key.TenantID = identity.TenantID(other)
		}},
		{name: "current legal hold", deny: true, change: func(t *testing.T, tx pgx.Tx, key *PrivacyExportWorkerJobKey, _ *uint64) {
			if _, err := tx.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1
WHERE tenant_id=$1 AND user_id=$2`, string(key.TenantID), string(key.UserID)); err != nil {
				t.Fatal("set current hold in fixture transaction", err)
			}
		}},
		{name: "advanced privacy epoch", deny: true, change: func(t *testing.T, tx pgx.Tx, key *PrivacyExportWorkerJobKey, _ *uint64) {
			if _, err := tx.Exec(ctx, `UPDATE identity.users SET privacy_epoch=privacy_epoch+1
WHERE tenant_id=$1 AND user_id=$2`, string(key.TenantID), string(key.UserID)); err != nil {
				t.Fatal("advance primary authority in fixture transaction", err)
			}
		}},
		{name: "retained seal digest substituted", deny: true, change: func(t *testing.T, tx pgx.Tx, key *PrivacyExportWorkerJobKey, _ *uint64) {
			if _, err := tx.Exec(ctx, `UPDATE identity.privacy_export_objects SET manifest_digest=set_byte(manifest_digest,0,get_byte(manifest_digest,0)#1)
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(key.TenantID), string(key.UserID), string(key.ExportID)); err != nil {
				t.Fatal("substitute private fixture metadata", err)
			}
		}},
	} {
		t.Run("ready selection "+variant.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal("open original read transaction", err)
			}
			defer tx.Rollback(ctx)
			key, generation := original.Job, original.Generation
			if variant.change != nil {
				variant.change(t, tx, &key, &generation)
			}
			ready, err := readReadyPrivacyDownloadArtifact(ctx, tx, store.config.EvidenceKeys, key, generation)
			if variant.deny {
				if err == nil || ready.manifest.Valid() {
					t.Fatal("unavailable exact artifact returned usable metadata", err)
				}
				return
			}
			record := ready.manifest.Record()
			if err != nil || !ready.manifest.Valid() || ready.generation != generation || !ready.publishedAt.Equal(publishedAt) || ready.checkedAt.Before(publishedAt) ||
				record.ExportID != key.ExportID || record.SubjectID != key.UserID || record.TenantID != key.TenantID || record.Digest != sealed.ManifestDigest {
				t.Fatal("readiness did not preserve the independently retained publication", err)
			}
			checkReadyArtifactGrantBinding(t, ready)
			checkReadyArtifactWorkCustody(t, ctx, tx, store.config.EvidenceKeys, key, ready)
		})
	}
}

func checkReadyArtifactWorkCustody(t *testing.T, ctx context.Context, tx pgx.Tx, keys []identity.PrivacyExportEvidenceKey, key PrivacyExportWorkerJobKey, ready readyPrivacyDownloadArtifact) {
	t.Helper()
	b, declaration := privacyDownloadIssuancePlanFixture(t)
	b.TenantID, b.UserID, b.ActorID, b.RecordID = key.TenantID, key.UserID, identity.ActorID(key.UserID), string(key.ExportID)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: PrivacyExportDownloadIssuanceOperation()}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	owner := &scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}
	call, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	state := &workState{ctx: call, tx: tx, binding: b, feature: declaration.Feature, featureInvocation: owner}
	plan := &admittedKernelPlan{binding: b, feature: declaration.Feature, privacyDownloadGeneration: ready.generation}
	state.featurePreparationPlan, state.featurePreparationCommand = plan, &command
	w := Work{state: state}
	manifest, at, err := w.RequireReadyPrivacyDownload(call, owner, command, keys)
	if err != nil || manifest.Record().Digest != ready.manifest.Record().Digest || at.Before(ready.checkedAt) {
		t.Fatal("original admitted Work did not resolve its own publication", err)
	}
	state.featurePreparationPlan, state.featurePreparationCommand = nil, nil
	state.featureInvocation = nil
	if authority, _, err := w.RequireReadyPrivacyDownload(call, owner, command, keys); err == nil || authority.Valid() || state.failed == nil {
		t.Fatal("a returned callback retained authority or ignored a poisoned Work", err)
	}
}

func checkReadyArtifactGrantBinding(t *testing.T, ready readyPrivacyDownloadArtifact) {
	t.Helper()
	m := ready.manifest.Record()
	p := capability.Payload{Operation: privacyDownloadPurpose, Resource: string(m.ExportID), Tenant: string(m.TenantID), Subject: string(m.SubjectID),
		Audiences: []string{"privacy-download"}, MaxUses: 1, IssuedAt: ready.checkedAt, NotBefore: ready.checkedAt, ExpiresAt: ready.checkedAt.Add(time.Second),
		Caveats: map[string]string{
			"publication_generation": strconv.FormatUint(ready.generation, 10),
			"privacy_epoch":          strconv.FormatUint(m.PrivacyEpoch, 10),
			"artifact_expires_us":    strconv.FormatInt(m.ExpiresAtMicroseconds, 10),
			"manifest_digest":        hex.EncodeToString(m.Digest[:]), "snapshot_digest": hex.EncodeToString(m.SnapshotDigest[:]),
			"archive_digest": hex.EncodeToString(m.ArchiveDigest[:]), "session_id": "original-session",
			"session_version": "4", "origin": "https://example.test",
		}}
	if !matchesReadyPrivacyDownloadGrant(ready, p) {
		t.Fatal("the current exact artifact permits matching grant metadata")
	}
	for _, field := range []string{"publication_generation", "privacy_epoch", "artifact_expires_us", "manifest_digest", "snapshot_digest", "archive_digest"} {
		original := p.Caveats[field]
		p.Caveats[field] = "not-its-issued-value"
		if matchesReadyPrivacyDownloadGrant(ready, p) {
			t.Fatalf("changed signed %s was allowed by the primary artifact fence", field)
		}
		p.Caveats[field] = original
	}
	p.ExpiresAt = ready.checkedAt
	if matchesReadyPrivacyDownloadGrant(ready, p) {
		t.Fatal("the comparison renewed a grant at its exact expiry")
	}
}
