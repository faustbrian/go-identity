package reference

import (
	"bytes"
	"crypto/sha256"
	"io"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestServePortablePrivacyDownloadReturnsCanonicalJSONFromOriginalSealedArtifact(t *testing.T) {
	cipher := newPrivacyArchiveCipherFixture(t)
	binding := privacyArchiveTestBinding(t)
	snapshot := binding.Snapshot.Record()
	row := identity.PrivacyExportPortableRowV1{
		Category: identity.PrivacyExportIdentity, ContributorID: "identity",
		JSON: []byte(`{"id":"` + string(snapshot.SubjectID) + `","status":"active","name":"Original portable profile"}`),
	}
	spec := identity.PrivacyExportPortableSpecV1{Snapshot: binding.Snapshot, MaximumBytes: binding.MaximumBytes}
	// Other owners are explicit absence descriptors in this bounded fixture,
	// not evidence of production contributor or download authorization coverage.
	for _, contributor := range snapshot.Contributors {
		fragment := identity.PrivacyExportFragmentV1{
			ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID, CommandID: snapshot.CommandID,
			PrivacyEpoch: snapshot.PrivacyEpoch, EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
			ContributorID: contributor.ContributorID, ContractMajor: contributor.ContractMajor, ContractMinor: contributor.ContractMinor,
			ProjectionID: contributor.ProjectionID, ScopeKeyDigest: contributor.ScopeKeyDigest,
			RequestedCheckpoint: contributor.Checkpoint, ObservedCheckpoint: contributor.Checkpoint, SchemaMajor: 1,
			Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		}
		var content []byte
		if contributor.ContributorID == row.ContributorID {
			content = append(append([]byte{'['}, row.JSON...), ']')
			fragment.Classification = identity.PrivacyExportFragmentData
			fragment.ContentLength, fragment.ContentDigest = uint64(len(content)), sha256.Sum256(content)
		}
		if err := binding.Snapshot.ValidateFragment(fragment, content, binding.MaximumBytes); err != nil {
			t.Fatal("fragment does not match the original snapshot and canonical row:", err)
		}
		spec.Fragments = append(spec.Fragments, fragment)
	}
	var canonical bytes.Buffer
	archive, err := identity.WritePrivacyExportPortableV1(t.Context(), &canonical, spec, func(yield func(identity.PrivacyExportPortableRowV1, error) bool) {
		yield(row, nil)
	})
	if err != nil {
		t.Fatal("render canonical portable JSON:", err)
	}
	key, err := identity.NewPrivacyExportEvidenceKey(snapshot.EvidenceKeyVersion, [32]byte{49})
	if err != nil {
		t.Fatal(err)
	}
	admission := identity.PrivacyExportRequestReceipt{
		Status: identity.PrivacyExportQueued, Snapshot: snapshot,
		ExpectedAuthorityVersion: snapshot.IdentityVersion, ExpectedPrivacyEpoch: snapshot.PrivacyEpoch - 1,
		MaximumBytes: binding.MaximumBytes, ArtifactTTL: time.Hour,
		IntentDigest: sha256.Sum256([]byte("original portable download fixture admission")),
	}
	created := snapshot.RequestedAtMicroseconds + time.Second.Microseconds()
	manifest, err := key.SealExportManifestV1(admission, identity.PrivacyExportSealedManifestSpecV1{
		Fragments: spec.Fragments, ArchiveDigest: archive.Digest, ArchiveByteLength: archive.ByteLength,
		EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: binding.KeyVersion,
		ObjectReferenceDigest: sha256.Sum256([]byte("original portable download fixture object")),
		CreatedAtMicroseconds: created, ExpiresAtMicroseconds: created + admission.ArtifactTTL.Microseconds(),
	})
	if err != nil {
		t.Fatal("seal the original canonical archive and admission:", err)
	}
	ciphertext := cipher.encrypt(t, canonical.Bytes(), binding, privacyArchivePlaintext{Bytes: archive.ByteLength, Digest: archive.Digest})
	material := kernel.PrivacyDownloadPlaintextBinding{Snapshot: binding.Snapshot, Manifest: manifest, MaximumBytes: binding.MaximumBytes}

	t.Run("original sealed artifact", func(t *testing.T) {
		root, directory := privacyArchiveFileStoreTestRoot(t)
		source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
		result, err := servePortablePrivacyDownload(t.Context(), root, cipher.cipher, source, material)
		if result.Body != nil {
			defer result.Body.Close()
		}
		if err != nil || result.Body == nil {
			t.Fatal("serve the original authenticated portable artifact:", err)
		}
		actual, err := io.ReadAll(result.Body)
		if err != nil || !bytes.Equal(actual, canonical.Bytes()) || bytes.Equal(actual, ciphertext) ||
			result.ByteLength != uint64(len(actual)) || result.ByteLength != archive.ByteLength ||
			result.SHA256 != sha256.Sum256(actual) || result.SHA256 != archive.Digest {
			t.Fatal("download did not return the exact canonical plaintext and whole-document metadata:", err)
		}
		if source.closes != 1 {
			t.Fatal("portable download did not close its owned ciphertext")
		}
		privacyDownloadAssertNoFiles(t, directory)
	})

	t.Run("foreign snapshot", func(t *testing.T) {
		root, directory := privacyArchiveFileStoreTestRoot(t)
		foreign := material
		foreign.Snapshot = privacyArchiveTestSnapshot(t, func(s *identity.PrivacyExportSnapshotSpecV1) { s.PrivacyEpoch++ })
		source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
		result, err := servePortablePrivacyDownload(t.Context(), root, cipher.cipher, source, foreign)
		if result.Body != nil {
			defer result.Body.Close()
		}
		if err == nil || result.Body != nil || source.closes != 1 {
			t.Fatal("foreign snapshot released plaintext or retained the owned ciphertext:", err)
		}
		privacyDownloadAssertNoFiles(t, directory)
	})
}
