//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Compose the retained native profile, contacts, and OAuth account through the
// published renderer and manifest. Other owners are explicit absence probes
// in this component test, not production coverage. The archive is test memory
// only: no external storage, artifact encryption, publication, or download.
func provePortableFixtureArchive(t *testing.T, ctx context.Context, key identity.PrivacyExportEvidenceKey, receipt identity.PrivacyExportRequestReceipt, lease PrivacyExportWorkerLease, native map[string]identity.PrivacyExportFragmentV1, payloads map[string][]byte) identity.PrivacyExportSealedManifestSpecV1 {
	t.Helper()
	leaseRecord, ok := lease.Record()
	if !ok {
		t.Fatal("fixture did not retain the exact lease")
	}
	snapshot := leaseRecord.Snapshot
	r := snapshot.Record()
	spec := identity.PrivacyExportPortableSpecV1{Snapshot: snapshot, MaximumBytes: receipt.MaximumBytes}
	byCategory := make(map[identity.PrivacyExportCategory][]identity.PrivacyExportPortableRowV1)
	for _, binding := range r.Contributors {
		f, actual := native[binding.ContributorID]
		if !actual {
			spec.Fragments = append(spec.Fragments, identity.PrivacyExportFragmentV1{
				ExportID: r.ExportID, TenantID: r.TenantID, SubjectID: r.SubjectID, CommandID: r.CommandID,
				PrivacyEpoch: r.PrivacyEpoch, EvidenceKeyVersion: r.EvidenceKeyVersion, SnapshotDigest: r.Digest,
				ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
				ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
				RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
				Classification: identity.PrivacyExportFragmentNotApplicable, ContentDigest: sha256.Sum256(nil),
			})
			continue
		}
		spec.Fragments = append(spec.Fragments, f)
		if f.Classification == identity.PrivacyExportFragmentNotApplicable {
			if f.ContentLength != 0 || len(payloads[binding.ContributorID]) != 0 {
				t.Fatal("retained policy omission had content")
			}
			continue
		}
		category := identity.PrivacyExportIdentifiers
		switch binding.ContributorID {
		case "identity":
			category = identity.PrivacyExportIdentity
		case "identity/oauth":
			category = identity.PrivacyExportAccounts
		}
		// Independent row oracle for the component fixture. The renderer still
		// checks exact reassembly against the previously retained digest.
		var originals []json.RawMessage
		if err := json.Unmarshal(payloads[binding.ContributorID], &originals); err != nil || len(originals) != 1 {
			t.Fatal("native fixture did not produce its one retained row", err)
		}
		byCategory[category] = append(byCategory[category], identity.PrivacyExportPortableRowV1{Category: category, ContributorID: binding.ContributorID, JSON: originals[0]})
	}
	var rows []identity.PrivacyExportPortableRowV1
	for _, category := range []identity.PrivacyExportCategory{identity.PrivacyExportIdentity, identity.PrivacyExportAccounts, identity.PrivacyExportIdentifiers} {
		rows = append(rows, byCategory[category]...)
	}
	if len(rows) != 4 {
		t.Fatal("portable component omitted a native contributor")
	}
	var buffer bytes.Buffer
	archive, err := identity.WritePrivacyExportPortableV1(ctx, &buffer, spec, func(next func(identity.PrivacyExportPortableRowV1, error) bool) {
		for _, row := range rows {
			if !next(row, nil) {
				return
			}
		}
	})
	if err != nil || archive.Digest != sha256.Sum256(buffer.Bytes()) || archive.ByteLength != uint64(buffer.Len()) {
		t.Fatal("published renderer did not produce exact portable plaintext", err)
	}
	for _, original := range []string{"Original Profile", "owner@example.test", "+15550001111", "portable-oauth-owned", "oidc-portable"} {
		if !bytes.Contains(buffer.Bytes(), []byte(original)) {
			t.Fatal("archive lost a retained native field")
		}
	}
	for _, excluded := range []string{"Later Profile", "Other profile", "new@example.test", "provider-internal", "foreign@example.test", "fixture=excluded",
		"portable-sso", "portable-oauth-unassociated", "portable-oauth-unlinked", "portable-oauth-foreign", "private.example.test", "exact-private-provider-subject", "portable-oauth-disabled"} {
		if bytes.Contains(buffer.Bytes(), []byte(excluded)) {
			t.Fatal("archive emitted a later, unrelated, or disallowed field")
		}
	}
	created := r.RequestedAtMicroseconds
	manifest := identity.PrivacyExportSealedManifestSpecV1{
		Fragments: spec.Fragments, ArchiveDigest: archive.Digest, ArchiveByteLength: archive.ByteLength,
		EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: 1,
		ObjectReferenceDigest: sha256.Sum256([]byte("fixture-only-object-reference")),
		CreatedAtMicroseconds: created, ExpiresAtMicroseconds: created + receipt.ArtifactTTL.Microseconds(),
	}
	sealed, err := key.SealExportManifestV1(receipt, manifest)
	if err != nil || !sealed.Valid() || sealed.Record().ArchiveDigest != archive.Digest {
		t.Fatal("could not seal the real rendered bytes with exact retained metadata", err)
	}
	return manifest
}
