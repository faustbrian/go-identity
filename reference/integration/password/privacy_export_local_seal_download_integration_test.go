//go:build integration

package passwordintegration_test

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
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type nativePrivacyLocalSealedArtifact struct {
	publication kernel.PrivacyExportWorkerPublication
	manifest    identity.PrivacyExportSealedManifestV1
	snapshot    identity.PrivacyExportSnapshotV1
	seal        kernel.PrivacyExportWorkerObjectSeal
	archive     *os.Root
	staging     *os.Root
	keys        *envelope.Service
	references  map[uint32]string
	ciphertext  []byte
	fileInfo    os.FileInfo
}

type nativePrivacyLocalSealExpected struct {
	tenant           identity.TenantID
	subject          identity.UserID
	identityRow      []byte
	localeRow        []byte
	localeFragment   []byte
	localeCheckpoint uint64
}

// Capture the public field oracle before admission. It does not read staged
// fragments, decrypt an archive or use the production portable renderer.
func captureNativePrivacyLocalSealExpected(t *testing.T, ctx context.Context, pool *database.Pool, intent identity.PrivacyExportRequestCommand) nativePrivacyLocalSealExpected {
	t.Helper()
	var subject, status string
	var name *string
	if err := pool.Raw().QueryRow(ctx, `SELECT u.user_id,u.status,p.name FROM identity.users u
LEFT JOIN identity.user_profiles p USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`,
		string(intent.Binding.TenantID), string(intent.Binding.UserID)).Scan(&subject, &status, &name); err != nil ||
		subject != string(intent.Binding.UserID) || status != "active" {
		t.Fatal("capture original public identity fields before privacy admission", err)
	}
	var profileName string
	if name != nil {
		profileName = *name
	}
	identityRow, err := json.Marshal(struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Name   string `json:"name,omitempty"`
	}{subject, status, profileName})
	if err != nil {
		t.Fatal("encode independently captured identity row", err)
	}
	var locale string
	var version, notice, checkpoint uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT locale,version,notice_version,checkpoint FROM identity_i18n.preferences
WHERE tenant_id=$1 AND subject_id=$2 AND NOT closed`, string(intent.Binding.TenantID), subject).Scan(
		&locale, &version, &notice, &checkpoint); err != nil || locale != "fi" || version != 1 || notice != 7 || checkpoint != 1 {
		t.Fatal("capture the independently seeded original locale checkpoint", err)
	}
	localeRow, err := json.Marshal(struct {
		ID     string `json:"id"`
		Locale string `json:"locale"`
	}{subject, locale})
	if err != nil {
		t.Fatal("encode independently captured public locale", err)
	}
	// The native i18n projection reserves position 1 for the empty baseline;
	// prepareNativePrivacyLocaleJournal seeds its first retained update at 2.
	const localeFragment = `{"checkpoint":2,"consentNoticeVersion":7,"locale":"fi","version":1}`
	return nativePrivacyLocalSealExpected{
		tenant: intent.Binding.TenantID, subject: intent.Binding.UserID, identityRow: identityRow, localeRow: localeRow,
		localeFragment: []byte(localeFragment), localeCheckpoint: 2,
	}
}

// Assemble the expected wire document from captured public fields and the
// authenticated original metadata, independently of the archive writer.
func nativePrivacyLocalSealExpectedPlaintext(t *testing.T, artifact nativePrivacyLocalSealedArtifact, captured nativePrivacyLocalSealExpected) []byte {
	t.Helper()
	manifest := artifact.manifest.Record()
	snapshot := artifact.snapshot.Record()
	if !artifact.manifest.Valid() || !artifact.snapshot.Valid() || captured.tenant != snapshot.TenantID ||
		captured.subject != snapshot.SubjectID || len(snapshot.Contributors) != 23 || len(manifest.Fragments) != len(snapshot.Contributors) ||
		manifest.SnapshotDigest != snapshot.Digest {
		t.Fatal("local download oracle requires the original authenticated captured vector")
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
	portableManifest := struct {
		ExportID    identity.PrivacyExportJobID `json:"export_id"`
		CapturedAt  string                      `json:"captured_at"`
		Included    []string                    `json:"included"`
		Omitted     []omission                  `json:"omitted"`
		Fragments   []fragmentReceipt           `json:"fragments"`
		Limitations []struct{}                  `json:"limitations"`
	}{ExportID: snapshot.ExportID, CapturedAt: time.UnixMicro(snapshot.RequestedAtMicroseconds).UTC().Format(time.RFC3339Nano),
		Included: []string{"identity"}, Omitted: []omission{}, Fragments: []fragmentReceipt{}, Limitations: []struct{}{}}
	identityContent := append(append([]byte{'['}, captured.identityRow...), ']')
	identitySeen, localeSeen := false, false
	for i, binding := range snapshot.Contributors {
		fragment := manifest.Fragments[i]
		classification := identity.PrivacyExportFragmentNotApplicable
		var content []byte
		switch binding.ContributorID {
		case "identity":
			identitySeen = true
			classification, content = identity.PrivacyExportFragmentData, identityContent
		case "identity/i18n":
			localeSeen = true
			classification, content = identity.PrivacyExportFragmentData, captured.localeFragment
			if binding.Checkpoint.Position != captured.localeCheckpoint {
				t.Fatal("archive selected a different locale cut from the independently captured update")
			}
		}
		digest := sha256.Sum256(content)
		if fragment.ContributorID != binding.ContributorID || fragment.Classification != classification ||
			fragment.ContentLength != uint64(len(content)) || fragment.ContentDigest != digest ||
			fragment.RequestedCheckpoint != binding.Checkpoint || fragment.ObservedCheckpoint != binding.Checkpoint {
			t.Fatal("held manifest does not describe the independently captured identity, locale or explicit absent owner")
		}
		portableManifest.Fragments = append(portableManifest.Fragments, fragmentReceipt{binding.ContributorID, classification, hex.EncodeToString(digest[:])})
	}
	if !identitySeen || !localeSeen {
		t.Fatal("captured portable profile omitted a real identity or locale owner")
	}
	for _, category := range []string{"accounts", "identifiers", "sessions", "devices", "organizations", "memberships", "consents"} {
		portableManifest.Omitted = append(portableManifest.Omitted, omission{category, "not-applicable"})
	}
	metadata, err := json.Marshal(portableManifest)
	if err != nil {
		t.Fatal("encode independently expected portable metadata", err)
	}
	var expected bytes.Buffer
	expected.WriteString(`{"format":"identity-portable-json-v1","schema_version":1,"identity":[`)
	expected.Write(captured.identityRow)
	expected.WriteByte(',')
	expected.Write(captured.localeRow)
	expected.WriteString(`],"accounts":[],"identifiers":[],"sessions":[],"devices":[],"organizations":[],"memberships":[],"consents":[],"manifest":`)
	expected.Write(metadata)
	expected.WriteByte('}')
	if manifest.ArchiveByteLength != uint64(expected.Len()) || manifest.ArchiveDigest != sha256.Sum256(expected.Bytes()) {
		t.Fatal("sealed archive does not match independently captured public fields and metadata")
	}
	return expected.Bytes()
}

// Reuse the real native cookie/CSRF issuer and selected HTTPS journey. Unlike
// the portable-wire fixture, storage is borrowed directly from the sealer;
// this helper never installs, encrypts or replaces an archive.
func proveNativePrivacyLocalSealDownload(t *testing.T, ctx context.Context, pool *database.Pool, issuer *sessionpg.PrivacyDownloadIssuer, statusOwner *sessionpg.PrivacyExportStatusReader, issuedConfig sessionpg.PrivacyDownloadIssuerConfig, issueRequest sessionpg.PrivacyDownloadIssueRequest, artifact nativePrivacyLocalSealedArtifact, captured nativePrivacyLocalSealExpected, cookieWire, csrfWire string, consumer *nativePrivacyDownloadConsumer) {
	t.Helper()
	sealed, valid := artifact.seal.Record()
	published, hasPublication := artifact.publication.Record()
	manifest := artifact.manifest.Record()
	if !valid || !hasPublication || published.State != "published" || sealed.ManifestDigest != manifest.Digest ||
		issueRequest.ExportID != manifest.ExportID || issueRequest.PublicationGeneration != sealed.Reservation.Generation {
		t.Fatal("HTTPS download requires the exact native local-seal publication")
	}
	plaintext := nativePrivacyLocalSealExpectedPlaintext(t, artifact, captured)
	storage, err := reference.NewLocalPrivacyDownloadStorage(artifact.archive)
	if err != nil {
		t.Fatal("borrow actual native-sealer ciphertext storage", err)
	}
	native, err := sessionpg.NewPrivacyDownloader(pool, sessionpg.PrivacyDownloaderConfig{
		Coordinator: issuedConfig.Coordinator, Source: issuedConfig.Source, Authorization: issuedConfig.Authorization,
		PolicyID: issuedConfig.PolicyID, PolicyVersion: issuedConfig.PolicyVersion, AuditRetentionVersion: issuedConfig.AuditRetentionVersion,
		Origin: issuedConfig.Origin, Audience: issuedConfig.Audience, Issuer: issuedConfig.Issuer,
		EvidenceKeys: issuedConfig.EvidenceKeys, Capabilities: issuedConfig.Capabilities, Storage: storage,
	})
	if err != nil {
		t.Fatal("compose native downloader for the actual locally sealed artifact", err)
	}
	portable, err := reference.NewPortablePrivacyDownloader(native, artifact.staging, artifact.keys, artifact.references)
	if err != nil {
		t.Fatal("compose portable download without replacing native ciphertext", err)
	}
	waitNativePrivacyDownloadCreationBoundary(t, ctx, manifest.CreatedAtMicroseconds)
	proveNativePrivacyDownloadHTTP(t, ctx, pool, issuer, statusOwner, issueRequest, portable, issuedConfig.Audience, cookieWire, csrfWire, plaintext, manifest.ArchiveDigest, consumer)
	name := "object-" + string(sealed.Reservation.ObjectID)
	retained, readErr := artifact.archive.ReadFile(name)
	info, statErr := artifact.archive.Stat(name)
	if readErr != nil || statErr != nil || !bytes.Equal(retained, artifact.ciphertext) || !os.SameFile(info, artifact.fileInfo) ||
		sha256.Sum256(retained) != sealed.Ciphertext.Digest {
		t.Fatal("authenticated HTTPS download replaced its native-sealer ciphertext", readErr, statErr)
	}
	var manifestWire, manifestDigest []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT manifest_record,manifest_digest FROM identity.privacy_export_objects
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND object_id=$4 AND status='published'`, string(manifest.TenantID),
		string(manifest.SubjectID), string(manifest.ExportID), string(sealed.Reservation.ObjectID)).Scan(&manifestWire, &manifestDigest); err != nil {
		t.Fatal("read unchanged native manifest after HTTPS consumption", err)
	}
	heldWire, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(heldWire, manifestWire) || !bytes.Equal(manifestDigest, sealed.ManifestDigest[:]) {
		t.Fatal("HTTPS consumption changed the held native manifest digest", err)
	}
	if files, err := fs.ReadDir(artifact.staging.FS(), "."); err != nil || len(files) != 0 {
		t.Fatal("HTTPS download retained private response staging files", err)
	}
}
