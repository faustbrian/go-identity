//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"filippo.io/age"
	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// This fixture implements only Reference's existing v1 AGE wire contract from
// privacy_archive_cipher.go. It does not expose a production encryption API or
// claim that the absent owners' production contributors have been exercised.
func buildNativePortableWireFixture(t *testing.T, ctx context.Context, snapshot identity.PrivacyExportSnapshotV1, maximumBytes uint64) (fragments []identity.PrivacyExportFragmentV1, plaintext []byte, ciphertext []byte, service *envelope.Service, references map[uint32]string) {
	t.Helper()
	if ctx == nil || !snapshot.Valid() || maximumBytes == 0 || maximumBytes > 1<<30 {
		t.Fatal("portable wire fixture requires the original bounded snapshot")
	}
	if err := ctx.Err(); err != nil {
		t.Fatal("portable wire fixture context", err)
	}
	record := snapshot.Record()
	if len(record.Contributors) != 23 {
		t.Fatal("portable wire fixture requires all 23 original contributor bindings")
	}
	rowJSON, err := json.Marshal(struct {
		ID     identity.UserID `json:"id"`
		Status string          `json:"status"`
		Name   string          `json:"name"`
	}{ID: record.SubjectID, Status: "active", Name: "Original portable profile"})
	if err != nil {
		t.Fatal("encode original portable identity row", err)
	}
	row := identity.PrivacyExportPortableRowV1{Category: identity.PrivacyExportIdentity, ContributorID: "identity", JSON: rowJSON}
	identityRows := 0
	for _, contributor := range record.Contributors {
		fragment := identity.PrivacyExportFragmentV1{
			ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
			PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
			ContributorID: contributor.ContributorID, ContractMajor: contributor.ContractMajor, ContractMinor: contributor.ContractMinor,
			ProjectionID: contributor.ProjectionID, ScopeKeyDigest: contributor.ScopeKeyDigest,
			RequestedCheckpoint: contributor.Checkpoint, ObservedCheckpoint: contributor.Checkpoint, SchemaMajor: 1,
			Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
		}
		var content []byte
		if contributor.ContributorID == row.ContributorID {
			identityRows++
			content = append(append([]byte{'['}, row.JSON...), ']')
			fragment.Classification = identity.PrivacyExportFragmentData
			fragment.ContentLength, fragment.ContentDigest = uint64(len(content)), sha256.Sum256(content)
		}
		if err := snapshot.ValidateFragment(fragment, content, maximumBytes); err != nil {
			t.Fatal("portable fragment lost its original snapshot binding or byte ceiling", err)
		}
		fragments = append(fragments, fragment)
	}
	if identityRows != 1 {
		t.Fatal("portable wire fixture requires one identity row and 22 explicit not-applicable fragments")
	}
	var canonical bytes.Buffer
	archive, err := identity.WritePrivacyExportPortableV1(ctx, &canonical, identity.PrivacyExportPortableSpecV1{
		Snapshot: snapshot, Fragments: fragments, MaximumBytes: maximumBytes,
	}, func(yield func(identity.PrivacyExportPortableRowV1, error) bool) {
		yield(row, nil)
	})
	if err != nil {
		t.Fatal("render original canonical portable archive", err)
	}
	plaintext = canonical.Bytes()
	if archive.ByteLength != uint64(len(plaintext)) || archive.Digest != sha256.Sum256(plaintext) {
		t.Fatal("portable writer metadata does not describe the exact canonical plaintext")
	}

	const reference = "native-portable-archive-fixture-v1"
	material := bytes.Repeat([]byte{101}, 32)
	provider, err := keyring.New(map[string][]byte{reference: material})
	clear(material)
	if err != nil {
		t.Fatal("compose retained immutable portable archive fixture key", err)
	}
	service, err = envelope.NewService(provider)
	if err != nil {
		t.Fatal("compose real portable archive envelope service", err)
	}
	references = map[uint32]string{1: reference}
	associated, err := envelope.NewContext(map[string]string{
		"domain": "golib-identity-archive-v1", "tenant_id": string(record.TenantID), "subject_id": string(record.SubjectID),
		"export_id": string(record.ExportID), "privacy_epoch": strconv.FormatUint(record.PrivacyEpoch, 10),
		"snapshot_sha256": hex.EncodeToString(record.Digest[:]), "key_version": "1",
		"plaintext_sha256": hex.EncodeToString(archive.Digest[:]), "plaintext_bytes": strconv.FormatUint(archive.ByteLength, 10),
	})
	if err != nil {
		t.Fatal("bind portable archive to the production v1 associated fields", err)
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	var encrypted bytes.Buffer
	sink := &nativePortableWireBoundedWriter{ctx: bounded, buffer: &encrypted, remaining: maximumBytes}
	recipient := nativePortableWireRecipient{ctx: bounded, service: service, reference: reference, associated: associated}
	writer, err := age.Encrypt(sink, recipient)
	if err != nil {
		t.Fatal("open production-compatible AGE portable archive", err)
	}
	if _, err := writer.Write(plaintext); err != nil {
		t.Fatal("encrypt complete original portable plaintext", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal("finalize bounded portable AGE ciphertext", err)
	}
	if err := bounded.Err(); err != nil {
		t.Fatal("portable archive encryption context", err)
	}
	ciphertext = encrypted.Bytes()
	if uint64(len(ciphertext)) > maximumBytes || len(ciphertext) <= len(plaintext) {
		t.Fatal("portable AGE ciphertext violates its original admission ceiling or lacks encryption overhead")
	}
	return fragments, plaintext, ciphertext, service, references
}

type nativePortableWireRecipient struct {
	ctx        context.Context
	service    *envelope.Service
	reference  string
	associated envelope.Context
}

func (r nativePortableWireRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	// Reference's v1 AGE stanza wraps the 16-byte AGE file key, not the archive.
	if len(fileKey) != 16 {
		return nil, errors.New("portable wire fixture: invalid AGE file key length")
	}
	wrapped, err := r.service.Encrypt(r.ctx, envelope.EncryptRequest{Plaintext: fileKey, KeyReference: r.reference, Context: r.associated})
	if err != nil {
		return nil, err
	}
	if wrapped.KeyReference() != r.reference {
		return nil, errors.New("portable wire fixture: changed immutable wrapping reference")
	}
	data, err := wrapped.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if len(data) > 72<<10 {
		return nil, errors.New("portable wire fixture: oversized v1 wrapped file key")
	}
	return []*age.Stanza{{Type: "golib-identity-archive-v1", Body: data}}, nil
}

type nativePortableWireBoundedWriter struct {
	ctx       context.Context
	buffer    *bytes.Buffer
	remaining uint64
}

func (w *nativePortableWireBoundedWriter) Write(data []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if uint64(len(data)) > w.remaining {
		return 0, errors.New("portable wire fixture: ciphertext exceeds original admission ceiling")
	}
	n, err := w.buffer.Write(data)
	w.remaining -= uint64(n)
	return n, err
}
