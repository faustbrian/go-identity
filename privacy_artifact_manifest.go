package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
)

// ErrInvalidPrivacyExportSealedManifest redacts invalid artifact evidence.
var ErrInvalidPrivacyExportSealedManifest = errors.New("identity: invalid privacy export sealed manifest")

// PrivacyExportSealedManifestSpecV1 describes the canonical archive and the
// exact fragments used to produce it. Archive digest and length cover the
// canonical bytes before encryption. ObjectReferenceDigest covers the opaque
// storage reference, not the encrypted object or its contents. Fragments must
// be in snapshot order; treat the mutable input as sensitive and do not mutate
// it during sealing. The original admitted TTL applies from artifact creation.
type PrivacyExportSealedManifestSpecV1 struct {
	Fragments                 []PrivacyExportFragmentV1
	ArchiveDigest             [32]byte
	ArchiveByteLength         uint64
	EncryptionEnvelopeVersion uint16
	EncryptionKeyVersion      uint32
	ObjectReferenceDigest     [32]byte
	CreatedAtMicroseconds     int64
	ExpiresAtMicroseconds     int64
}

// PrivacyExportSealedManifestRecordV1 is the durable authentication record,
// including its domain-separated MAC in Digest. It contains no archive bytes,
// object reference, encryption key or download credential. Treat this scoped
// metadata as sensitive. Verify against the original retained queued receipt.
type PrivacyExportSealedManifestRecordV1 struct {
	SchemaMajor, SchemaMinor uint16
	ExportID                 PrivacyExportJobID
	TenantID                 TenantID
	SubjectID                UserID
	PrivacyEpoch             uint64
	EvidenceKeyVersion       uint32
	SnapshotDigest           [32]byte
	IntentDigest             [32]byte
	PrivacyExportSealedManifestSpecV1
	Digest [32]byte
}

// PrivacyExportSealedManifestV1 is immutable authenticated metadata, not
// evidence of archive storage, current primary authority or permission to
// publish or download. Its zero value is invalid. Serialize Record explicitly.
type PrivacyExportSealedManifestV1 struct {
	record *PrivacyExportSealedManifestRecordV1
}

// Valid reports successful construction or reconstruction, not current
// eligibility or that any opaque object still exists.
func (m PrivacyExportSealedManifestV1) Valid() bool { return m.record != nil }

// Record returns an owned deep copy for sensitive durable storage.
func (m PrivacyExportSealedManifestV1) Record() PrivacyExportSealedManifestRecordV1 {
	if m.record == nil {
		return PrivacyExportSealedManifestRecordV1{}
	}
	return clonePrivacyExportManifestRecord(*m.record)
}

func clonePrivacyExportManifestRecord(r PrivacyExportSealedManifestRecordV1) PrivacyExportSealedManifestRecordV1 {
	r.Fragments = slices.Clone(r.Fragments)
	return r
}

// MarshalJSON refuses to serialize the opaque value as an empty object.
func (PrivacyExportSealedManifestV1) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidPrivacyExportSealedManifest
}

// SealExportManifestV1 authenticates complete artifact metadata against the
// original queued admission with the snapshot's retained evidence key. The
// trusted caller must load the actual journal receipt and verify fragment and
// archive bytes independently. This method does no I/O, reread or publication.
func (k PrivacyExportEvidenceKey) SealExportManifestV1(admission PrivacyExportRequestReceipt, spec PrivacyExportSealedManifestSpecV1) (PrivacyExportSealedManifestV1, error) {
	s := admission.Snapshot
	r := PrivacyExportSealedManifestRecordV1{
		SchemaMajor: 1, ExportID: s.ExportID, TenantID: s.TenantID, SubjectID: s.SubjectID,
		PrivacyEpoch: s.PrivacyEpoch, EvidenceKeyVersion: s.EvidenceKeyVersion,
		SnapshotDigest: s.Digest, IntentDigest: admission.IntentDigest, PrivacyExportSealedManifestSpecV1: spec,
	}
	digest, ok := k.exportManifestDigest(admission, r)
	if !ok {
		return PrivacyExportSealedManifestV1{}, ErrInvalidPrivacyExportSealedManifest
	}
	r.Digest = digest
	r = clonePrivacyExportManifestRecord(r)
	return PrivacyExportSealedManifestV1{record: &r}, nil
}

// VerifyExportManifestV1 checks an exact retained record. It never renews
// expiry, reorders fragments, changes keys or makes the job downloadable.
// Neither the receipt nor record may be mutated concurrently with verification.
func (k PrivacyExportEvidenceKey) VerifyExportManifestV1(admission PrivacyExportRequestReceipt, record PrivacyExportSealedManifestRecordV1) (PrivacyExportSealedManifestV1, error) {
	want, ok := k.exportManifestDigest(admission, record)
	if !ok || !hmac.Equal(want[:], record.Digest[:]) {
		return PrivacyExportSealedManifestV1{}, ErrInvalidPrivacyExportSealedManifest
	}
	r := clonePrivacyExportManifestRecord(record)
	return PrivacyExportSealedManifestV1{record: &r}, nil
}

func (k PrivacyExportEvidenceKey) exportManifestDigest(a PrivacyExportRequestReceipt, r PrivacyExportSealedManifestRecordV1) ([32]byte, bool) {
	s := a.Snapshot
	if a.Status != PrivacyExportQueued || a.ExpectedAuthorityVersion == 0 || !unlinkVersion(a.ExpectedPrivacyEpoch) ||
		s.PrivacyEpoch != a.ExpectedPrivacyEpoch+1 || !validPrivacyArtifactPolicy(a.MaximumBytes, a.ArtifactTTL) || a.IntentDigest == ([32]byte{}) ||
		r.SchemaMajor != 1 || r.SchemaMinor != 0 || r.ExportID != s.ExportID || r.TenantID != s.TenantID || r.SubjectID != s.SubjectID ||
		r.PrivacyEpoch != s.PrivacyEpoch || r.EvidenceKeyVersion != s.EvidenceKeyVersion || r.SnapshotDigest != s.Digest || r.IntentDigest != a.IntentDigest {
		return [32]byte{}, false
	}
	if _, err := k.VerifySnapshotV1(s); err != nil || !validPrivacyManifestArtifact(a, r.PrivacyExportSealedManifestSpecV1) {
		return [32]byte{}, false
	}
	return k.mac("identity-privacy-export-manifest-v1", privacyExportManifestCBOR(a, r)), true
}

func validPrivacyManifestArtifact(a PrivacyExportRequestReceipt, spec PrivacyExportSealedManifestSpecV1) bool {
	const lastUnixMicrosecond = 253402300799999999 // 9999-12-31T23:59:59.999999Z
	emptyDigest := sha256.Sum256(nil)
	ttl := a.ArtifactTTL.Microseconds()
	if spec.ArchiveByteLength == 0 || spec.ArchiveByteLength > a.MaximumBytes ||
		spec.ArchiveDigest == ([32]byte{}) || spec.ArchiveDigest == emptyDigest || spec.EncryptionEnvelopeVersion != 1 || spec.EncryptionKeyVersion == 0 ||
		spec.ObjectReferenceDigest == ([32]byte{}) || spec.ObjectReferenceDigest == emptyDigest || spec.CreatedAtMicroseconds < a.Snapshot.RequestedAtMicroseconds ||
		spec.CreatedAtMicroseconds > lastUnixMicrosecond-ttl || spec.ExpiresAtMicroseconds != spec.CreatedAtMicroseconds+ttl {
		return false
	}
	return validPrivacyExportFragmentMetadata(&a.Snapshot, spec.Fragments, a.MaximumBytes)
}

func validPrivacyExportFragmentMetadata(snapshot *PrivacyExportSnapshotRecordV1, fragments []PrivacyExportFragmentV1, remaining uint64) bool {
	if len(fragments) != len(snapshot.Contributors) {
		return false
	}
	emptyDigest := sha256.Sum256(nil)
	for i, f := range fragments {
		if !matchesPrivacyFragmentV1(snapshot, snapshot.Contributors[i], f) || f.ContentLength > remaining {
			return false
		}
		switch f.Classification {
		case PrivacyExportFragmentData:
			if f.ContentLength == 0 || f.ContentDigest == ([32]byte{}) || f.ContentDigest == emptyDigest {
				return false
			}
		case PrivacyExportFragmentNotApplicable:
			if f.ContentLength != 0 || f.ContentDigest != emptyDigest {
				return false
			}
		default:
			return false
		}
		remaining -= f.ContentLength
	}
	return true
}

// The closed V1 tuple authenticates the record without its final MAC, plus
// the original queued receipt's fences and policy (which are not mutable job
// state). Each fragment includes both checkpoints and every retained field.
func privacyExportManifestCBOR(a PrivacyExportRequestReceipt, r PrivacyExportSealedManifestRecordV1) []byte {
	b := privacyCBORHead(nil, 4, 12)
	b = privacyCBORHead(b, 0, uint64(r.SchemaMajor))
	b = privacyCBORHead(b, 0, uint64(r.SchemaMinor))
	b = privacyCBORText(b, string(r.ExportID))
	b = privacyCBORText(b, string(r.TenantID))
	b = privacyCBORText(b, string(r.SubjectID))
	b = privacyCBORHead(b, 0, r.PrivacyEpoch)
	b = privacyCBORHead(b, 0, uint64(r.EvidenceKeyVersion))
	b = privacyManifestCBORDigest(b, r.SnapshotDigest)
	b = privacyManifestCBORDigest(b, r.IntentDigest)

	b = privacyCBORHead(b, 4, 4)
	b = privacyCBORHead(b, 0, a.ExpectedAuthorityVersion)
	b = privacyCBORHead(b, 0, a.ExpectedPrivacyEpoch)
	b = privacyCBORHead(b, 0, a.MaximumBytes)
	b = privacyCBORHead(b, 0, uint64(a.ArtifactTTL.Microseconds()))

	b = privacyCBORHead(b, 4, 7)
	b = privacyManifestCBORDigest(b, r.ArchiveDigest)
	b = privacyCBORHead(b, 0, r.ArchiveByteLength)
	b = privacyCBORHead(b, 0, uint64(r.EncryptionEnvelopeVersion))
	b = privacyCBORHead(b, 0, uint64(r.EncryptionKeyVersion))
	b = privacyManifestCBORDigest(b, r.ObjectReferenceDigest)
	b = privacyManifestCBORTime(b, r.CreatedAtMicroseconds)
	b = privacyManifestCBORTime(b, r.ExpiresAtMicroseconds)

	b = privacyCBORHead(b, 4, uint64(len(r.Fragments)))
	for _, f := range r.Fragments {
		b = appendPrivacyManifestFragmentCBOR(b, f)
	}
	return b
}

func appendPrivacyManifestFragmentCBOR(b []byte, f PrivacyExportFragmentV1) []byte {
	b = privacyCBORHead(b, 4, 19)
	b = privacyCBORText(b, string(f.ExportID))
	b = privacyCBORText(b, string(f.TenantID))
	b = privacyCBORText(b, string(f.SubjectID))
	b = privacyCBORText(b, string(f.CommandID))
	b = privacyCBORHead(b, 0, f.PrivacyEpoch)
	b = privacyCBORHead(b, 0, uint64(f.EvidenceKeyVersion))
	b = privacyManifestCBORDigest(b, f.SnapshotDigest)
	b = privacyCBORText(b, f.ContributorID)
	b = privacyCBORHead(b, 0, uint64(f.ContractMajor))
	b = privacyCBORHead(b, 0, uint64(f.ContractMinor))
	b = privacyCBORText(b, string(f.ProjectionID))
	b = privacyManifestCBORDigest(b, f.ScopeKeyDigest)
	b = privacyManifestCBORCheckpoint(b, f.RequestedCheckpoint)
	b = privacyManifestCBORCheckpoint(b, f.ObservedCheckpoint)
	b = privacyCBORHead(b, 0, uint64(f.SchemaMajor))
	b = privacyCBORHead(b, 0, uint64(f.SchemaMinor))
	b = privacyCBORText(b, string(f.Classification))
	b = privacyCBORHead(b, 0, f.ContentLength)
	return privacyManifestCBORDigest(b, f.ContentDigest)
}

func privacyManifestCBORDigest(b []byte, digest [32]byte) []byte {
	return append(privacyCBORHead(b, 2, 32), digest[:]...)
}

func privacyManifestCBORTime(b []byte, micros int64) []byte {
	if micros < 0 {
		return privacyCBORHead(b, 1, uint64(-(micros + 1)))
	}
	return privacyCBORHead(b, 0, uint64(micros))
}

func privacyManifestCBORCheckpoint(b []byte, c PrivacyExportCheckpointV1) []byte {
	b = privacyCBORHead(b, 4, 3)
	b = privacyCBORHead(b, 0, uint64(c.Major))
	b = privacyCBORHead(b, 0, uint64(c.Minor))
	return privacyCBORHead(b, 0, c.Position)
}

func (PrivacyExportSealedManifestSpecV1) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.PrivacyExportSealedManifestSpecV1(redacted)")
}

func (PrivacyExportSealedManifestRecordV1) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.PrivacyExportSealedManifestRecordV1(redacted)")
}

func (PrivacyExportSealedManifestV1) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.PrivacyExportSealedManifestV1(redacted)")
}
