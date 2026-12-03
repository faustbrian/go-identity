package identity

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func privacyArtifactManifestFixture(t *testing.T) (PrivacyExportEvidenceKey, PrivacyExportRequestReceipt, PrivacyExportSealedManifestSpecV1) {
	t.Helper()
	command, result, key := privacyReceiptFixture(t)
	snapshot, err := result.ValidatePrivacyExportRequest(command, key)
	if err != nil {
		t.Fatal("fixture is not a genuine queued admission", err)
	}
	admission := *result.PrivacyExport
	spec := PrivacyExportSealedManifestSpecV1{
		ArchiveDigest: sha256.Sum256([]byte("canonical archive fixture")), ArchiveByteLength: 1024,
		EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: 3,
		ObjectReferenceDigest: sha256.Sum256([]byte("opaque object reference fixture")),
		CreatedAtMicroseconds: 1_000_000,
		ExpiresAtMicroseconds: 1_000_000 + admission.ArtifactTTL.Microseconds(),
	}
	for i, binding := range admission.Snapshot.Contributors {
		var content []byte
		fragment := PrivacyExportFragmentV1{
			ExportID: admission.Snapshot.ExportID, TenantID: admission.Snapshot.TenantID,
			SubjectID: admission.Snapshot.SubjectID, CommandID: admission.Snapshot.CommandID,
			PrivacyEpoch: admission.Snapshot.PrivacyEpoch, EvidenceKeyVersion: admission.Snapshot.EvidenceKeyVersion,
			SnapshotDigest: admission.Snapshot.Digest, ContributorID: binding.ContributorID,
			ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint,
			SchemaMajor: 1, Classification: PrivacyExportFragmentNotApplicable,
			ContentDigest: sha256.Sum256(nil),
		}
		if i == 0 {
			content = []byte(`{"events":[],"schema":1}`)
			fragment.Classification = PrivacyExportFragmentData
			fragment.ContentLength = uint64(len(content))
			fragment.ContentDigest = sha256.Sum256(content)
		}
		if err := snapshot.ValidateFragment(fragment, content, admission.MaximumBytes); err != nil {
			t.Fatal("fixture fragment does not match actual canonical bytes", err)
		}
		spec.Fragments = append(spec.Fragments, fragment)
	}
	return key, admission, spec
}

func TestPrivacyArtifactManifestAuthenticatesExactMetadataAndDurableRoundTrip(t *testing.T) {
	key, admission, spec := privacyArtifactManifestFixture(t)
	manifest, err := key.SealExportManifestV1(admission, spec)
	if err != nil || !manifest.Valid() {
		t.Fatal("complete manifest rejected", err)
	}
	record := manifest.Record()
	if record.SchemaMajor != 1 || record.SchemaMinor != 0 || record.ExportID != admission.Snapshot.ExportID || record.TenantID != admission.Snapshot.TenantID || record.SubjectID != admission.Snapshot.SubjectID || record.PrivacyEpoch != admission.Snapshot.PrivacyEpoch || record.EvidenceKeyVersion != admission.Snapshot.EvidenceKeyVersion || record.SnapshotDigest != admission.Snapshot.Digest || record.IntentDigest != admission.IntentDigest {
		t.Fatal("manifest lost its exact admission binding")
	}
	if !reflect.DeepEqual(record.Fragments, spec.Fragments) || len(record.Fragments) != 23 || record.ArchiveDigest != spec.ArchiveDigest || record.ArchiveByteLength != spec.ArchiveByteLength || record.EncryptionEnvelopeVersion != spec.EncryptionEnvelopeVersion || record.EncryptionKeyVersion != spec.EncryptionKeyVersion || record.ObjectReferenceDigest != spec.ObjectReferenceDigest || record.CreatedAtMicroseconds != spec.CreatedAtMicroseconds || record.ExpiresAtMicroseconds != spec.ExpiresAtMicroseconds {
		t.Fatal("manifest changed supplied artifact metadata")
	}
	if record.Digest == ([32]byte{}) || record.Digest == record.SnapshotDigest || record.Digest == record.IntentDigest {
		t.Fatal("manifest did not obtain distinct authenticated evidence")
	}
	if _, err := json.Marshal(manifest); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) {
		t.Fatal("opaque manifest must explicitly convert to a record before storage", err)
	}
	wire, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var durable PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(wire, &durable); err != nil {
		t.Fatal(err)
	}
	verified, err := key.VerifyExportManifestV1(admission, durable)
	if err != nil || !verified.Valid() || !reflect.DeepEqual(verified.Record(), record) {
		t.Fatal("durable manifest reconstruction changed metadata", err)
	}
	if (PrivacyExportSealedManifestV1{}).Valid() || !reflect.DeepEqual((PrivacyExportSealedManifestV1{}).Record(), PrivacyExportSealedManifestRecordV1{}) {
		t.Fatal("zero manifest fabricated evidence")
	}
}

func TestPrivacyArtifactManifestOwnsAllFragmentStorage(t *testing.T) {
	key, admission, spec := privacyArtifactManifestFixture(t)
	wantFragments := append([]PrivacyExportFragmentV1(nil), spec.Fragments...)
	manifest, err := key.SealExportManifestV1(admission, spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fragments[0].ContentDigest[0]++
	admission.Snapshot.Contributors[0].Checkpoint.Position++
	returned := manifest.Record()
	returned.Fragments[0].ContentLength++
	if !reflect.DeepEqual(manifest.Record().Fragments, wantFragments) {
		t.Fatal("sealed manifest aliased spec or Record output")
	}
	_, admission, _ = privacyArtifactManifestFixture(t)
	durable := manifest.Record()
	verified, err := key.VerifyExportManifestV1(admission, durable)
	if err != nil {
		t.Fatal(err)
	}
	durable.Fragments[0].ObservedCheckpoint.Position++
	if !reflect.DeepEqual(verified.Record().Fragments, wantFragments) {
		t.Fatal("verified manifest aliased durable input")
	}
	if _, err := key.VerifyExportManifestV1(admission, durable); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) {
		t.Fatal("mutated durable input accepted", err)
	}
}

func TestPrivacyArtifactManifestAcceptsCompleteExplicitAbsence(t *testing.T) {
	key, admission, spec := privacyArtifactManifestFixture(t)
	for i := range spec.Fragments {
		spec.Fragments[i].Classification = PrivacyExportFragmentNotApplicable
		spec.Fragments[i].ContentLength = 0
		spec.Fragments[i].ContentDigest = sha256.Sum256(nil)
	}
	spec.ArchiveByteLength = 1
	manifest, err := key.SealExportManifestV1(admission, spec)
	if err != nil || !manifest.Valid() || !reflect.DeepEqual(manifest.Record().Fragments, spec.Fragments) {
		t.Fatal("complete proved absence treated as missing fragments", err)
	}
}

func TestPrivacyArtifactManifestRejectsIncompleteReorderedAndMismatchedFragments(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*PrivacyExportSealedManifestSpecV1)
	}{
		{"missing", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments = s.Fragments[:22] }},
		{"extra", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments = append(s.Fragments, s.Fragments[0]) }},
		{"duplicate", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[1] = s.Fragments[0] }},
		{"reordered", func(s *PrivacyExportSealedManifestSpecV1) {
			s.Fragments[0], s.Fragments[1] = s.Fragments[1], s.Fragments[0]
		}},
		{"export", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ExportID = "AgICAgICAgICAgICAgICAg" }},
		{"tenant", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].TenantID = "AgICAgICAgICAgICAgICAg" }},
		{"subject", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].SubjectID = "AgICAgICAgICAgICAgICAg" }},
		{"command", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].CommandID = "AgICAgICAgICAgICAgICAg" }},
		{"epoch", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].PrivacyEpoch++ }},
		{"evidence key", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].EvidenceKeyVersion++ }},
		{"snapshot", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].SnapshotDigest[0]++ }},
		{"contributor", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ContributorID = "unknown" }},
		{"contract major", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ContractMajor++ }},
		{"contract minor", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ContractMinor++ }},
		{"projection", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ProjectionID = PrivacyExportStagedSubjectV1 }},
		{"scope", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ScopeKeyDigest[0]++ }},
		{"requested checkpoint", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].RequestedCheckpoint.Position++ }},
		{"observed checkpoint", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ObservedCheckpoint.Position++ }},
		{"checkpoint schema", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ObservedCheckpoint.Minor++ }},
		{"fragment schema major", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].SchemaMajor++ }},
		{"fragment schema minor", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].SchemaMinor++ }},
		{"unknown classification", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].Classification = "empty" }},
		{"empty data", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ContentLength = 0 }},
		{"missing data digest", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ContentDigest = [32]byte{} }},
		{"data with empty digest", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[0].ContentDigest = sha256.Sum256(nil) }},
		{"absence with bytes", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[1].ContentLength = 1 }},
		{"absence without digest", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[1].ContentDigest = [32]byte{} }},
		{"absence with wrong digest", func(s *PrivacyExportSealedManifestSpecV1) { s.Fragments[1].ContentDigest[0]++ }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, admission, spec := privacyArtifactManifestFixture(t)
			tc.mutate(&spec)
			manifest, err := key.SealExportManifestV1(admission, spec)
			if !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || manifest.Valid() {
				t.Fatal("invalid fragment metadata admitted", err)
			}
		})
	}
}

func TestPrivacyArtifactManifestBoundsArchiveAndFragmentAggregateIndependently(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(PrivacyExportRequestReceipt, *PrivacyExportSealedManifestSpecV1)
	}{
		{"empty archive", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) { s.ArchiveByteLength = 0 }},
		{"archive over admission", func(a PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.ArchiveByteLength = a.MaximumBytes + 1
		}},
		{"missing archive digest", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.ArchiveDigest = [32]byte{}
		}},
		{"fragment over admission", func(a PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.Fragments[0].ContentLength = a.MaximumBytes + 1
		}},
		{"aggregate over admission", func(a PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.Fragments[0].ContentLength = a.MaximumBytes
			s.Fragments[1].Classification, s.Fragments[1].ContentLength = PrivacyExportFragmentData, 1
			s.Fragments[1].ContentDigest = sha256.Sum256([]byte("x"))
		}},
		{"aggregate overflow", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.Fragments[0].ContentLength = math.MaxUint64
			s.Fragments[1].Classification, s.Fragments[1].ContentLength = PrivacyExportFragmentData, 1
			s.Fragments[1].ContentDigest = sha256.Sum256([]byte("x"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, admission, spec := privacyArtifactManifestFixture(t)
			tc.mutate(admission, &spec)
			if manifest, err := key.SealExportManifestV1(admission, spec); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || manifest.Valid() {
				t.Fatal("artifact byte bound bypassed", err)
			}
		})
	}
	key, admission, spec := privacyArtifactManifestFixture(t)
	spec.ArchiveByteLength = admission.MaximumBytes
	spec.Fragments[0].ContentLength = admission.MaximumBytes
	if manifest, err := key.SealExportManifestV1(admission, spec); err != nil || !manifest.Valid() {
		t.Fatal("independent inclusive bounds were combined or truncated", err)
	}
}

func TestPrivacyArtifactManifestRejectsUnknownEncryptionAndInvalidLifetime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(PrivacyExportRequestReceipt, *PrivacyExportSealedManifestSpecV1)
	}{
		{"missing envelope", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.EncryptionEnvelopeVersion = 0
		}},
		{"unknown envelope", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.EncryptionEnvelopeVersion = 2
		}},
		{"missing encryption key", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) { s.EncryptionKeyVersion = 0 }},
		{"missing object reference", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.ObjectReferenceDigest = [32]byte{}
		}},
		{"creation before request", func(a PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.CreatedAtMicroseconds = a.Snapshot.RequestedAtMicroseconds - 1
			s.ExpiresAtMicroseconds = s.CreatedAtMicroseconds + a.ArtifactTTL.Microseconds()
		}},
		{"shortened ttl", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) { s.ExpiresAtMicroseconds-- }},
		{"renewed ttl", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) { s.ExpiresAtMicroseconds++ }},
		{"nonpositive lifetime", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.ExpiresAtMicroseconds = s.CreatedAtMicroseconds
		}},
		{"creation outside timestamp range", func(a PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.CreatedAtMicroseconds = -62135596800000001
			s.ExpiresAtMicroseconds = s.CreatedAtMicroseconds + a.ArtifactTTL.Microseconds()
		}},
		{"expiry outside timestamp range", func(a PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.CreatedAtMicroseconds = 253402300799999999
			s.ExpiresAtMicroseconds = s.CreatedAtMicroseconds + a.ArtifactTTL.Microseconds()
		}},
		{"overflowing lifetime", func(_ PrivacyExportRequestReceipt, s *PrivacyExportSealedManifestSpecV1) {
			s.CreatedAtMicroseconds, s.ExpiresAtMicroseconds = math.MaxInt64-1, math.MinInt64+1
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, admission, spec := privacyArtifactManifestFixture(t)
			tc.mutate(admission, &spec)
			if manifest, err := key.SealExportManifestV1(admission, spec); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || manifest.Valid() {
				t.Fatal("invalid encryption or lifetime admitted", err)
			}
		})
	}
	key, admission, spec := privacyArtifactManifestFixture(t)
	spec.CreatedAtMicroseconds = admission.Snapshot.RequestedAtMicroseconds
	spec.ExpiresAtMicroseconds = spec.CreatedAtMicroseconds + admission.ArtifactTTL.Microseconds()
	spec.EncryptionKeyVersion = math.MaxUint32
	if manifest, err := key.SealExportManifestV1(admission, spec); err != nil || !manifest.Valid() {
		t.Fatal("exact request time or full-width encryption version rejected", err)
	}
}

func TestPrivacyArtifactManifestRejectsTamperingWithoutRepair(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*PrivacyExportSealedManifestRecordV1)
	}{
		{"schema major", func(r *PrivacyExportSealedManifestRecordV1) { r.SchemaMajor++ }},
		{"schema minor", func(r *PrivacyExportSealedManifestRecordV1) { r.SchemaMinor++ }},
		{"export", func(r *PrivacyExportSealedManifestRecordV1) { r.ExportID = "AgICAgICAgICAgICAgICAg" }},
		{"tenant", func(r *PrivacyExportSealedManifestRecordV1) { r.TenantID = "AgICAgICAgICAgICAgICAg" }},
		{"subject", func(r *PrivacyExportSealedManifestRecordV1) { r.SubjectID = "AgICAgICAgICAgICAgICAg" }},
		{"epoch", func(r *PrivacyExportSealedManifestRecordV1) { r.PrivacyEpoch++ }},
		{"evidence key", func(r *PrivacyExportSealedManifestRecordV1) { r.EvidenceKeyVersion++ }},
		{"snapshot digest", func(r *PrivacyExportSealedManifestRecordV1) { r.SnapshotDigest[0]++ }},
		{"intent digest", func(r *PrivacyExportSealedManifestRecordV1) { r.IntentDigest[0]++ }},
		{"fragment digest", func(r *PrivacyExportSealedManifestRecordV1) { r.Fragments[0].ContentDigest[0]++ }},
		{"fragment length", func(r *PrivacyExportSealedManifestRecordV1) { r.Fragments[0].ContentLength++ }},
		{"fragment order", func(r *PrivacyExportSealedManifestRecordV1) {
			r.Fragments[0], r.Fragments[1] = r.Fragments[1], r.Fragments[0]
		}},
		{"archive digest", func(r *PrivacyExportSealedManifestRecordV1) { r.ArchiveDigest[0]++ }},
		{"archive length", func(r *PrivacyExportSealedManifestRecordV1) { r.ArchiveByteLength++ }},
		{"envelope", func(r *PrivacyExportSealedManifestRecordV1) { r.EncryptionEnvelopeVersion++ }},
		{"encryption key", func(r *PrivacyExportSealedManifestRecordV1) { r.EncryptionKeyVersion++ }},
		{"object reference", func(r *PrivacyExportSealedManifestRecordV1) { r.ObjectReferenceDigest[0]++ }},
		{"creation", func(r *PrivacyExportSealedManifestRecordV1) { r.CreatedAtMicroseconds++; r.ExpiresAtMicroseconds++ }},
		{"expiry", func(r *PrivacyExportSealedManifestRecordV1) { r.ExpiresAtMicroseconds++ }},
		{"digest", func(r *PrivacyExportSealedManifestRecordV1) { r.Digest[0]++ }},
		{"snapshot digest substitution", func(r *PrivacyExportSealedManifestRecordV1) { r.Digest = r.SnapshotDigest }},
		{"intent digest substitution", func(r *PrivacyExportSealedManifestRecordV1) { r.Digest = r.IntentDigest }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, admission, spec := privacyArtifactManifestFixture(t)
			manifest, err := key.SealExportManifestV1(admission, spec)
			if err != nil {
				t.Fatal(err)
			}
			record := manifest.Record()
			tc.mutate(&record)
			if verified, err := key.VerifyExportManifestV1(admission, record); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || verified.Valid() {
				t.Fatal("tampered manifest accepted", err)
			}
		})
	}
}

func TestPrivacyArtifactManifestRequiresAuthenticRetainedSnapshotAndAdmissionPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*PrivacyExportRequestReceipt)
	}{
		{"zero receipt", func(a *PrivacyExportRequestReceipt) { *a = PrivacyExportRequestReceipt{} }},
		{"ready", func(a *PrivacyExportRequestReceipt) { a.Status = PrivacyExportReady }},
		{"running", func(a *PrivacyExportRequestReceipt) { a.Status = PrivacyExportRunning }},
		{"cancelled", func(a *PrivacyExportRequestReceipt) { a.Status = PrivacyExportCancelled }},
		{"failed", func(a *PrivacyExportRequestReceipt) { a.Status = PrivacyExportFailed }},
		{"expired", func(a *PrivacyExportRequestReceipt) { a.Status = PrivacyExportExpired }},
		{"unknown status", func(a *PrivacyExportRequestReceipt) { a.Status = "unknown" }},
		{"unauthenticated snapshot", func(a *PrivacyExportRequestReceipt) { a.Snapshot.IdentityVersion++ }},
		{"changed checkpoint", func(a *PrivacyExportRequestReceipt) { a.Snapshot.Contributors[0].Checkpoint.Position++ }},
		{"missing retained key version", func(a *PrivacyExportRequestReceipt) { a.Snapshot.EvidenceKeyVersion = 0 }},
		{"missing intent", func(a *PrivacyExportRequestReceipt) { a.IntentDigest = [32]byte{} }},
		{"missing authority version", func(a *PrivacyExportRequestReceipt) { a.ExpectedAuthorityVersion = 0 }},
		{"epoch mismatch", func(a *PrivacyExportRequestReceipt) { a.ExpectedPrivacyEpoch++ }},
		{"epoch overflow", func(a *PrivacyExportRequestReceipt) { a.ExpectedPrivacyEpoch = math.MaxUint64 }},
		{"zero bound", func(a *PrivacyExportRequestReceipt) { a.MaximumBytes = 0 }},
		{"bound below profile", func(a *PrivacyExportRequestReceipt) { a.MaximumBytes = 1<<20 - 1 }},
		{"bound above profile", func(a *PrivacyExportRequestReceipt) { a.MaximumBytes = 1<<30 + 1 }},
		{"zero ttl", func(a *PrivacyExportRequestReceipt) { a.ArtifactTTL = 0 }},
		{"fractional ttl", func(a *PrivacyExportRequestReceipt) { a.ArtifactTTL += time.Nanosecond }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, admission, spec := privacyArtifactManifestFixture(t)
			manifest, err := key.SealExportManifestV1(admission, spec)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(&admission)
			if sealed, err := key.SealExportManifestV1(admission, spec); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || sealed.Valid() {
				t.Fatal("invalid admission sealed", err)
			}
			if verified, err := key.VerifyExportManifestV1(admission, manifest.Record()); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || verified.Valid() {
				t.Fatal("invalid admission verified", err)
			}
		})
	}
	for _, mutate := range []func(*PrivacyExportRequestReceipt){
		func(a *PrivacyExportRequestReceipt) { a.MaximumBytes++ },
		func(a *PrivacyExportRequestReceipt) { a.ArtifactTTL += time.Second },
		func(a *PrivacyExportRequestReceipt) { a.ExpectedAuthorityVersion++ },
		func(a *PrivacyExportRequestReceipt) { a.IntentDigest[0]++ },
	} {
		key, admission, spec := privacyArtifactManifestFixture(t)
		manifest, err := key.SealExportManifestV1(admission, spec)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&admission)
		if verified, err := key.VerifyExportManifestV1(admission, manifest.Record()); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || verified.Valid() {
			t.Fatal("changed retained admission policy verified", err)
		}
	}
}

func TestPrivacyArtifactManifestRejectsWrongUnavailableAndRotatedEvidenceKeys(t *testing.T) {
	key, admission, spec := privacyArtifactManifestFixture(t)
	manifest, err := key.SealExportManifestV1(admission, spec)
	if err != nil {
		t.Fatal(err)
	}
	wrongMaterial, err := NewPrivacyExportEvidenceKey(admission.Snapshot.EvidenceKeyVersion, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewPrivacyExportEvidenceKey(admission.Snapshot.EvidenceKeyVersion+1, [32]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, unavailable := range []PrivacyExportEvidenceKey{{}, wrongMaterial, rotated} {
		if sealed, err := unavailable.SealExportManifestV1(admission, spec); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || sealed.Valid() {
			t.Fatal("unavailable retained snapshot key sealed a manifest", err)
		}
		if verified, err := unavailable.VerifyExportManifestV1(admission, manifest.Record()); !errors.Is(err, ErrInvalidPrivacyExportSealedManifest) || verified.Valid() {
			t.Fatal("unavailable retained snapshot key verified a manifest", err)
		}
	}
}

func TestPrivacyArtifactManifestFormattingRedactsSensitiveMetadata(t *testing.T) {
	key, admission, spec := privacyArtifactManifestFixture(t)
	manifest, err := key.SealExportManifestV1(admission, spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{spec, manifest, manifest.Record()} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(verb, value)
			if !strings.Contains(text, "redacted") || strings.Contains(text, string(admission.Snapshot.SubjectID)) || strings.Contains(text, "opaque object reference fixture") {
				t.Fatal("manifest formatting disclosed retained metadata")
			}
		}
	}
}
