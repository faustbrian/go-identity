package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func readyPlaintextArtifactFixture(t *testing.T) readyPrivacyDownloadArtifact {
	t.Helper()
	lease := workerFragmentLeaseFixture(t, 2)
	key, err := identity.NewPrivacyExportEvidenceKey(7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := lease.Snapshot.Record()
	admission := identity.PrivacyExportRequestReceipt{
		Status: identity.PrivacyExportQueued, Snapshot: snapshot,
		ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: snapshot.PrivacyEpoch - 1,
		MaximumBytes: 1 << 20, ArtifactTTL: time.Hour,
		IntentDigest: sha256.Sum256([]byte("original ready download admission")),
	}
	object := PrivacyExportWorkerObjectID("AgICAgICAgICAgICAgICAg")
	created := time.UnixMicro(snapshot.RequestedAtMicroseconds).Add(time.Second)
	spec := identity.PrivacyExportSealedManifestSpecV1{
		ArchiveDigest: sha256.Sum256([]byte("original portable plaintext")), ArchiveByteLength: 64,
		EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: 3,
		ObjectReferenceDigest: sha256.Sum256([]byte(object)),
		CreatedAtMicroseconds: created.UnixMicro(), ExpiresAtMicroseconds: created.Add(admission.ArtifactTTL).UnixMicro(),
	}
	for _, contributor := range snapshot.Contributors {
		spec.Fragments = append(spec.Fragments, identity.PrivacyExportFragmentV1{
			ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
			CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch, EvidenceKeyVersion: snapshot.EvidenceKeyVersion,
			SnapshotDigest: snapshot.Digest, ContributorID: contributor.ContributorID,
			ContractMajor: contributor.ContractMajor, ContractMinor: contributor.ContractMinor,
			ProjectionID: contributor.ProjectionID, ScopeKeyDigest: contributor.ScopeKeyDigest,
			RequestedCheckpoint: contributor.Checkpoint, ObservedCheckpoint: contributor.Checkpoint,
			SchemaMajor: 1, Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		})
	}
	manifest, err := key.SealExportManifestV1(admission, spec)
	if err != nil {
		t.Fatal("fixture requires the original authenticated manifest", err)
	}
	return readyPrivacyDownloadArtifact{
		snapshot: lease.Snapshot, manifest: manifest, maximumBytes: admission.MaximumBytes,
		generation: 1, publishedAt: created.Add(time.Second), checkedAt: created.Add(2 * time.Second),
		object: object, ciphertext: PrivacyExportWorkerCiphertextReceipt{
			ByteLength: 96, Digest: sha256.Sum256([]byte("original private ciphertext")),
		},
	}
}

func TestPrivacyDownloadPlaintextBindingRetainsOriginalAuthenticatedMetadata(t *testing.T) {
	ready := readyPlaintextArtifactFixture(t)
	observed := PrivacyDownloadArchive{artifact: ready}
	binding, ok := observed.PlaintextBinding()
	if !ok || !reflect.DeepEqual(binding.Snapshot.Record(), ready.snapshot.Record()) ||
		!reflect.DeepEqual(binding.Manifest.Record(), ready.manifest.Record()) || binding.MaximumBytes != ready.maximumBytes {
		t.Fatal("trusted decryptor did not receive the exact original snapshot, seal and aggregate byte ceiling")
	}
	if !reflect.DeepEqual(observed.Manifest().Record(), binding.Manifest.Record()) {
		t.Fatal("plaintext binding selected a different manifest from the existing observation")
	}
	object, ciphertext, ok := observed.StorageBinding()
	if !ok || object != ready.object || ciphertext != ready.ciphertext {
		t.Fatal("plaintext metadata changed the existing private storage binding")
	}
	snapshot, manifest := binding.Snapshot.Record(), binding.Manifest.Record()
	snapshot.Contributors[0].Checkpoint.Position++
	manifest.Fragments[0].ObservedCheckpoint.Position++
	again, ok := observed.PlaintextBinding()
	if !ok || !reflect.DeepEqual(again.Snapshot.Record(), ready.snapshot.Record()) ||
		!reflect.DeepEqual(again.Manifest.Record(), ready.manifest.Record()) {
		t.Fatal("returned mutable records altered the retained plaintext binding")
	}
}

func TestPrivacyDownloadPlaintextBindingRejectsMissingOrInconsistentMetadata(t *testing.T) {
	original := readyPlaintextArtifactFixture(t)
	for _, variant := range []struct {
		name   string
		change func(*readyPrivacyDownloadArtifact)
	}{
		{"zero observation", func(a *readyPrivacyDownloadArtifact) { *a = readyPrivacyDownloadArtifact{} }},
		{"missing snapshot", func(a *readyPrivacyDownloadArtifact) { a.snapshot = identity.PrivacyExportSnapshotV1{} }},
		{"missing manifest", func(a *readyPrivacyDownloadArtifact) { a.manifest = identity.PrivacyExportSealedManifestV1{} }},
		{"missing byte ceiling", func(a *readyPrivacyDownloadArtifact) { a.maximumBytes = 0 }},
		{"byte ceiling below plaintext", func(a *readyPrivacyDownloadArtifact) { a.maximumBytes = a.manifest.Record().ArchiveByteLength - 1 }},
		{"byte ceiling below ciphertext", func(a *readyPrivacyDownloadArtifact) { a.maximumBytes = a.ciphertext.ByteLength - 1 }},
		{"byte ceiling above export bound", func(a *readyPrivacyDownloadArtifact) { a.maximumBytes = 1<<30 + 1 }},
		{"different authenticated snapshot", func(a *readyPrivacyDownloadArtifact) { a.snapshot = workerFragmentLeaseFixture(t, 3).Snapshot }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			changed := original
			variant.change(&changed)
			binding, ok := (PrivacyDownloadArchive{artifact: changed}).PlaintextBinding()
			if ok || binding.Snapshot.Valid() || binding.Manifest.Valid() || binding.MaximumBytes != 0 {
				t.Fatal("invalid observation released usable plaintext metadata")
			}
		})
	}
}

func TestPrivacyDownloadPlaintextBindingRemainsPartOfOriginalPublicationFence(t *testing.T) {
	original := readyPlaintextArtifactFixture(t)
	current := original
	current.checkedAt = current.checkedAt.Add(time.Microsecond)
	if !sameReadyPrivacyDownload(original, current) {
		t.Fatal("unchanged publication failed its normal later phase check")
	}
	for _, variant := range []struct {
		name   string
		change func(*readyPrivacyDownloadArtifact)
	}{
		{"original snapshot", func(a *readyPrivacyDownloadArtifact) { a.snapshot = workerFragmentLeaseFixture(t, 3).Snapshot }},
		{"missing original snapshot", func(a *readyPrivacyDownloadArtifact) { a.snapshot = identity.PrivacyExportSnapshotV1{} }},
		{"original admission byte ceiling", func(a *readyPrivacyDownloadArtifact) { a.maximumBytes++ }},
		{"missing original admission byte ceiling", func(a *readyPrivacyDownloadArtifact) { a.maximumBytes = 0 }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			changed := current
			variant.change(&changed)
			if sameReadyPrivacyDownload(original, changed) || sameReadyPrivacyDownload(changed, current) {
				t.Fatal("a phase substituted the original plaintext metadata while retaining the same object and manifest")
			}
		})
	}
}

func TestPrivacyDownloadPlaintextBindingRedactsFormattingAndRejectsSerialization(t *testing.T) {
	observed := PrivacyDownloadArchive{artifact: readyPlaintextArtifactFixture(t)}
	binding, ok := observed.PlaintextBinding()
	if !ok {
		t.Fatal("original authenticated observation did not expose metadata")
	}
	for _, value := range []any{binding, observed} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			formatted := fmt.Sprintf(format, value)
			if !strings.Contains(formatted, "REDACTED") || strings.Contains(formatted, string(observed.artifact.object)) ||
				strings.Contains(formatted, string(binding.Snapshot.Record().SubjectID)) || strings.Contains(formatted, "1048576") {
				t.Fatal("private plaintext observation metadata appeared in formatted output")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("private plaintext metadata was serialized")
		}
	}
}
