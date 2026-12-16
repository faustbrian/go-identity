//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Continue the already admitted paired export, not another setup or queue.
// Seal/Publish and the HTTPS continuation use the original native owners.
func proveReferenceOrganizationDirectoryPrivacyArchive(t *testing.T, ctx context.Context, f liveStores,
	staged referenceStagedPrivacyExport, evidence identity.PrivacyExportEvidenceKey, organizationContent, directoryContent []byte,
	selected reference.StoreConfiguration, member organizationTestHuman) {
	t.Helper()
	lease, valid := staged.Lease.Record()
	if !valid || staged.Retained.PrivacyExport == nil || lease.Snapshot.Record().CommandID != staged.Intent.Binding.CommandID {
		t.Fatal("archive continuation requires the original genuine paired export")
	}
	privateRoot := func() *os.Root {
		t.Helper()
		directory := t.TempDir()
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(directory)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := root.Close(); err != nil {
				t.Error(err)
			}
		})
		return root
	}
	staging, archive := privateRoot(), privateRoot()
	const referenceKey = "reference-directory-privacy-archive-v1"
	provider, err := keyring.New(map[string][]byte{referenceKey: bytes.Repeat([]byte{0xec}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	config := reference.LocalPrivacyExportSealerConfig{
		Store: staged.Store, FragmentReader: staged.Reader, Registry: staged.Registry,
		StagingRoot: staging, ArchiveRoot: archive, Envelope: crypto, KeyReferences: map[uint32]string{1: referenceKey},
	}
	sealer, err := reference.NewLocalPrivacyExportSealer(config)
	if err != nil {
		t.Fatal(err)
	}
	object, err := kernel.NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal(err)
	}
	seal, err := sealer.Seal(ctx, staged.Lease, object, 1)
	sealed, valid := seal.Record()
	if err != nil || !valid || sealed.Reservation.Job != lease.Job || sealed.Reservation.Generation != lease.Generation ||
		sealed.Reservation.ObjectID != object || sealed.Reservation.ObjectReferenceDigest != sha256.Sum256([]byte(object)) {
		t.Fatal("native renderer did not seal the original paired object", err)
	}
	filename := "object-" + string(object)
	ciphertext, err := archive.ReadFile(filename)
	if err != nil || !bytes.HasPrefix(ciphertext, []byte("age-encryption.org/v1\n")) ||
		sealed.Ciphertext.ByteLength != uint64(len(ciphertext)) || sealed.Ciphertext.Digest != sha256.Sum256(ciphertext) {
		t.Fatal("sealed metadata does not describe the actual encrypted paired archive", err)
	}
	info, err := archive.Stat(filename)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("paired archive is not a private regular object", err)
	}
	var manifestWire, manifestDigest []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT manifest_record,manifest_digest FROM identity.privacy_export_objects
 WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND object_id=$4 AND status='sealed'`,
		string(lease.Job.TenantID), string(lease.Job.UserID), string(lease.Job.ExportID), string(object)).Scan(&manifestWire, &manifestDigest); err != nil {
		t.Fatal("native sealed paired manifest unavailable", err)
	}
	var record identity.PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(manifestWire, &record); err != nil {
		t.Fatal(err)
	}
	manifest, err := evidence.VerifyExportManifestV1(*staged.Retained.PrivacyExport, record)
	if err != nil || record.Digest != sealed.ManifestDigest || !bytes.Equal(manifestDigest, record.Digest[:]) ||
		record.SnapshotDigest != lease.Snapshot.Record().Digest || record.ObjectReferenceDigest != sealed.Reservation.ObjectReferenceDigest ||
		record.EncryptionEnvelopeVersion != 1 || record.EncryptionKeyVersion != 1 ||
		record.ExpiresAtMicroseconds-record.CreatedAtMicroseconds != staged.Intent.ArtifactTTL.Microseconds() {
		t.Fatal("paired archive manifest lost original snapshot, exact object, key or expiry", err)
	}
	expected := referenceOrganizationDirectoryArchivePlaintext(t, lease.Snapshot, manifest, staged.IdentityRow, organizationContent, directoryContent)
	if record.ArchiveDigest != sha256.Sum256(expected) || record.ArchiveByteLength != uint64(len(expected)) {
		t.Fatal("native archive differs from independently captured core identity and paired contents")
	}
	// The existing recovery path decrypts and authenticates the retained file
	// against this newly rendered original snapshot; a manifest-only check does not.
	reopened, err := reference.NewLocalPrivacyExportSealer(config)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.Seal(ctx, staged.Lease, object, 1)
	recoveredRecord, valid := recovered.Record()
	if err != nil || !valid || recoveredRecord != sealed {
		t.Fatal("fresh sealer did not authenticate the original paired ciphertext", err)
	}
	after, readErr := archive.ReadFile(filename)
	afterInfo, statErr := archive.Stat(filename)
	if readErr != nil || statErr != nil || !bytes.Equal(after, ciphertext) || !os.SameFile(info, afterInfo) {
		t.Fatal("paired seal recovery replaced the original ciphertext", readErr, statErr)
	}
	publication, err := staged.Store.PublishObject(ctx, staged.Lease, seal)
	published, valid := publication.Record()
	if err != nil || !valid || published.State != "published" || published.PublishedAt.Before(sealed.SealedAt) ||
		published.ErasureOperationID != "" || published.ErasureGeneration != 0 {
		t.Fatal("original paired encrypted object did not become a native ready publication", err)
	}
	var jobState, objectState string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT j.status,o.status FROM identity.privacy_export_jobs j
 JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
 WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND o.object_id=$4`,
		string(lease.Job.TenantID), string(lease.Job.UserID), string(lease.Job.ExportID), string(object)).Scan(&jobState, &objectState); err != nil || jobState != "ready" || objectState != "published" {
		t.Fatal("native ready state does not retain the exact published paired object", err)
	}
	if files, err := fs.ReadDir(staging.FS(), "."); err != nil || len(files) != 0 {
		t.Fatal("paired archive retained private staging files", err)
	}
	proveReferenceOrganizationDirectoryArchiveDownload(t, ctx, f, selected, member, referenceDirectoryPublishedArchive{
		staged: staged, evidence: evidence, object: object, seal: sealed, manifest: record,
		root: archive, staging: staging, crypto: crypto, referenceKey: referenceKey,
		expected: expected, ciphertext: ciphertext, info: info,
	})
}

// Encode the field oracle without the production portable renderer. Every
// fragment remains checked against the exact captured native bytes and cut.
func referenceOrganizationDirectoryArchivePlaintext(t *testing.T, snapshot identity.PrivacyExportSnapshotV1,
	sealed identity.PrivacyExportSealedManifestV1, identityRow, organizationContent, directoryContent []byte) []byte {
	t.Helper()
	s, m := snapshot.Record(), sealed.Record()
	if !snapshot.Valid() || !sealed.Valid() || len(s.Contributors) != 23 || len(m.Fragments) != len(s.Contributors) {
		t.Fatal("paired archive oracle requires the original authenticated contributor vector")
	}
	var organizations, directory []json.RawMessage
	if json.Unmarshal(organizationContent, &organizations) != nil || len(organizations) != 2 ||
		json.Unmarshal(directoryContent, &directory) != nil || len(directory) != 1 || !json.Valid(identityRow) {
		t.Fatal("paired archive oracle lost independently captured field rows")
	}
	type fragmentReceipt struct {
		ContributorID  string                                       `json:"contributor_id"`
		Classification identity.PrivacyExportFragmentClassification `json:"classification"`
		SHA256         string                                       `json:"sha256"`
	}
	type omission struct {
		Category string `json:"category"`
		Reason   string `json:"reason"`
	}
	metadata := struct {
		ExportID    identity.PrivacyExportJobID `json:"export_id"`
		CapturedAt  string                      `json:"captured_at"`
		Included    []string                    `json:"included"`
		Omitted     []omission                  `json:"omitted"`
		Fragments   []fragmentReceipt           `json:"fragments"`
		Limitations []struct{}                  `json:"limitations"`
	}{ExportID: s.ExportID, CapturedAt: time.UnixMicro(s.RequestedAtMicroseconds).UTC().Format(time.RFC3339Nano),
		Included: []string{"identity", "organizations", "memberships"}, Omitted: []omission{}, Fragments: []fragmentReceipt{}, Limitations: []struct{}{}}
	identityContent := append(append([]byte{'['}, identityRow...), ']')
	for i, contributor := range s.Contributors {
		fragment := m.Fragments[i]
		classification := identity.PrivacyExportFragmentNotApplicable
		var content []byte
		switch contributor.ContributorID {
		case "identity":
			classification, content = identity.PrivacyExportFragmentData, identityContent
		case "organization":
			classification, content = identity.PrivacyExportFragmentData, organizationContent
		case "scim/organization":
			classification, content = identity.PrivacyExportFragmentData, directoryContent
		}
		digest := sha256.Sum256(content)
		if fragment.ContributorID != contributor.ContributorID || fragment.Classification != classification ||
			fragment.ContentLength != uint64(len(content)) || fragment.ContentDigest != digest ||
			fragment.RequestedCheckpoint != contributor.Checkpoint || fragment.ObservedCheckpoint != contributor.Checkpoint {
			t.Fatal("sealed fragment differs from captured identity, paired source or explicit absent-owner fixture")
		}
		metadata.Fragments = append(metadata.Fragments, fragmentReceipt{ContributorID: contributor.ContributorID,
			Classification: classification, SHA256: hex.EncodeToString(digest[:])})
	}
	for _, category := range []string{"accounts", "identifiers", "sessions", "devices", "consents"} {
		metadata.Omitted = append(metadata.Omitted, omission{Category: category, Reason: "not-applicable"})
	}
	wire, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	var expected bytes.Buffer
	expected.WriteString(`{"format":"identity-portable-json-v1","schema_version":1,"identity":[`)
	expected.Write(identityRow)
	expected.WriteString(`],"accounts":[],"identifiers":[],"sessions":[],"devices":[],"organizations":[`)
	expected.Write(organizations[0])
	expected.WriteString(`],"memberships":[`)
	expected.Write(organizations[1])
	expected.WriteByte(',')
	expected.Write(directory[0])
	expected.WriteString(`],"consents":[],"manifest":`)
	expected.Write(wire)
	expected.WriteByte('}')
	return expected.Bytes()
}
