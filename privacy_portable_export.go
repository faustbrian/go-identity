package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"iter"
	"slices"
	"time"
)

// PrivacyExportCategory is one of the eight V1 portable JSON sections.
type PrivacyExportCategory string

const (
	PrivacyExportIdentity      PrivacyExportCategory = "identity"
	PrivacyExportAccounts      PrivacyExportCategory = "accounts"
	PrivacyExportIdentifiers   PrivacyExportCategory = "identifiers"
	PrivacyExportSessions      PrivacyExportCategory = "sessions"
	PrivacyExportDevices       PrivacyExportCategory = "devices"
	PrivacyExportOrganizations PrivacyExportCategory = "organizations"
	PrivacyExportMemberships   PrivacyExportCategory = "memberships"
	PrivacyExportConsents      PrivacyExportCategory = "consents"
)

var privacyPortableCategories = [...]PrivacyExportCategory{
	PrivacyExportIdentity, PrivacyExportAccounts, PrivacyExportIdentifiers, PrivacyExportSessions,
	PrivacyExportDevices, PrivacyExportOrganizations, PrivacyExportMemberships, PrivacyExportConsents,
}

// ErrInvalidPrivacyExportPortableArchive redacts incompatible or unproved
// portable input and byte-bound failures.
var ErrInvalidPrivacyExportPortableArchive = errors.New("identity: invalid portable privacy export archive")

// PrivacyExportPortableLimitationReason is a redaction-approved closed reason.
type PrivacyExportPortableLimitationReason string

const (
	PrivacyExportProviderHeld PrivacyExportPortableLimitationReason = "provider-held"
	PrivacyExportLegalHold    PrivacyExportPortableLimitationReason = "legal-hold"
)

// PrivacyExportPortableLimitationV1 summarizes data omitted by a contributor.
// Composition must independently authorize the limitation; it is not legal-hold
// evidence and cannot increase download authority.
type PrivacyExportPortableLimitationV1 struct {
	ContributorID string                                `json:"contributor_id"`
	Reason        PrivacyExportPortableLimitationReason `json:"reason"`
}

// PrivacyExportPortableSpecV1 binds already verified fragment metadata to the
// captured snapshot. Limitations use contributor order then reason order. The
// caller passes the retained byte ceiling (or a stricter one), not a newly
// negotiated expansion.
type PrivacyExportPortableSpecV1 struct {
	Snapshot     PrivacyExportSnapshotV1
	Fragments    []PrivacyExportFragmentV1
	Limitations  []PrivacyExportPortableLimitationV1
	MaximumBytes uint64
}

// PrivacyExportPortableRowV1 is one compact canonical JSON object from the
// original fragment. JSON is borrowed through the iterator yield and is
// sensitive. Rendered fields are allowlisted; the original row's bytes are
// independently checked against the captured fragment length and digest.
type PrivacyExportPortableRowV1 struct {
	Category      PrivacyExportCategory
	ContributorID string
	JSON          []byte
}

func (PrivacyExportPortableRowV1) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identity.PrivacyExportPortableRowV1(redacted)")
}

// PrivacyExportPortableArchiveV1 describes the exact plaintext bytes. It is not
// a sealed object, permission to publish, or proof of current identity authority.
type PrivacyExportPortableArchiveV1 struct {
	Digest     [32]byte
	ByteLength uint64
}

type privacyPortableOmission struct {
	Category PrivacyExportCategory `json:"category"`
	Reason   string                `json:"reason"`
}

type privacyPortableFragmentReceipt struct {
	ContributorID  string                              `json:"contributor_id"`
	Classification PrivacyExportFragmentClassification `json:"classification"`
	Digest         string                              `json:"sha256"`
}

type privacyPortableManifest struct {
	ExportID    PrivacyExportJobID                  `json:"export_id"`
	CapturedAt  string                              `json:"captured_at"`
	Included    []PrivacyExportCategory             `json:"included"`
	Omitted     []privacyPortableOmission           `json:"omitted"`
	Fragments   []privacyPortableFragmentReceipt    `json:"fragments"`
	Limitations []PrivacyExportPortableLimitationV1 `json:"limitations"`
}

// WritePrivacyExportPortableV1 streams the closed eight-section plaintext
// document. Rows must be ordered by section, snapshot contributor, and opaque
// row ID. The caller independently verifies the actual fragment data and
// supplies a bounded, cancellable, private staging sink. Discard its partial
// output on any error. This performs no storage, encryption or authorization.
// Input slices must not be changed concurrently. The whole-document digest is
// returned separately because it cannot include itself in the document.
func WritePrivacyExportPortableV1(ctx context.Context, sink io.Writer, spec PrivacyExportPortableSpecV1, rows iter.Seq2[PrivacyExportPortableRowV1, error]) (PrivacyExportPortableArchiveV1, error) {
	var zero PrivacyExportPortableArchiveV1
	if ctx == nil || sink == nil || rows == nil || !spec.Snapshot.Valid() || len(spec.Fragments) != 23 || spec.MaximumBytes == 0 || spec.MaximumBytes > 1<<30 {
		return zero, ErrInvalidPrivacyExportPortableArchive
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	spec.Fragments = slices.Clone(spec.Fragments)
	manifest, positions, err := preparePrivacyPortableManifest(spec)
	if err != nil {
		return zero, err
	}
	w := privacyPortableWriter{ctx: ctx, sink: sink, digest: sha256.New(), limit: spec.MaximumBytes}
	w.text(`{"format":"identity-portable-json-v1","schema_version":1`)
	if w.err != nil {
		return zero, w.err
	}
	var included [len(privacyPortableCategories)]bool
	var payloads [23]privacyPortablePayload
	coreIdentitySeen := false
	section, owner := -1, -1
	var previousID string
	for row, rowErr := range rows {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		if rowErr != nil {
			return zero, UnavailableError{}
		}
		next := privacyPortableCategoryIndex(row.Category)
		nextOwner, exists := positions[row.ContributorID]
		if next < 0 || next < section || !exists || spec.Fragments[nextOwner].Classification != PrivacyExportFragmentData {
			return zero, ErrInvalidPrivacyExportPortableArchive
		}
		f := spec.Fragments[nextOwner]
		id, output, valid := projectPrivacyPortableRow(row, spec.Snapshot.record.SubjectID, f.RequestedCheckpoint.Position)
		if !valid || next == section && (nextOwner < owner || nextOwner == owner && id <= previousID) {
			return zero, ErrInvalidPrivacyExportPortableArchive
		}
		if !payloads[nextOwner].append(f, row.JSON) {
			return zero, ErrInvalidPrivacyExportPortableArchive
		}
		for section < next {
			if section >= 0 {
				w.text("]")
			}
			section++
			w.openSection(section)
		}
		if included[section] {
			w.text(",")
		}
		w.write(output)
		if w.err != nil {
			return zero, w.err
		}
		included[section] = true
		if row.Category == PrivacyExportIdentity && row.ContributorID == "identity" {
			coreIdentitySeen = true
		}
		owner, previousID = nextOwner, id
	}
	for i, fragment := range spec.Fragments {
		if fragment.Classification == PrivacyExportFragmentData && !payloads[i].matches(fragment) {
			return zero, ErrInvalidPrivacyExportPortableArchive
		}
	}
	if !coreIdentitySeen {
		return zero, ErrInvalidPrivacyExportPortableArchive
	}
	if section >= 0 {
		w.text("]")
	}
	for section++; section < len(privacyPortableCategories); section++ {
		w.openSection(section)
		w.text("]")
	}
	for i, category := range privacyPortableCategories {
		if included[i] {
			manifest.Included = append(manifest.Included, category)
		} else {
			manifest.Omitted = append(manifest.Omitted, privacyPortableOmission{Category: category, Reason: "not-applicable"})
		}
	}
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return zero, ErrInvalidPrivacyExportPortableArchive
	}
	w.text(`,"manifest":`)
	w.write(encoded)
	w.text("}")
	if w.err != nil {
		return zero, w.err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	var result PrivacyExportPortableArchiveV1
	result.ByteLength = w.size
	_ = w.digest.Sum(result.Digest[:0])
	return result, nil
}

func privacyPortableCategoryIndex(category PrivacyExportCategory) int {
	for i, candidate := range privacyPortableCategories {
		if category == candidate {
			return i
		}
	}
	return -1
}

func preparePrivacyPortableManifest(spec PrivacyExportPortableSpecV1) (privacyPortableManifest, map[string]int, error) {
	var zero privacyPortableManifest
	s := spec.Snapshot.record
	if len(spec.Fragments) != 23 || len(spec.Limitations) > 2*len(spec.Fragments) || !validPrivacyExportFragmentMetadata(s, spec.Fragments, spec.MaximumBytes) {
		return zero, nil, ErrInvalidPrivacyExportPortableArchive
	}
	positions := make(map[string]int, len(spec.Fragments))
	m := privacyPortableManifest{
		ExportID: s.ExportID, CapturedAt: time.UnixMicro(s.RequestedAtMicroseconds).UTC().Format(time.RFC3339Nano),
		Included: make([]PrivacyExportCategory, 0), Omitted: make([]privacyPortableOmission, 0),
		Fragments:   make([]privacyPortableFragmentReceipt, 0, len(spec.Fragments)),
		Limitations: append(make([]PrivacyExportPortableLimitationV1, 0, len(spec.Limitations)), spec.Limitations...),
	}
	for i, f := range spec.Fragments {
		positions[f.ContributorID] = i
		m.Fragments = append(m.Fragments, privacyPortableFragmentReceipt{f.ContributorID, f.Classification, hex.EncodeToString(f.ContentDigest[:])})
	}
	last := -1
	var lastReason PrivacyExportPortableLimitationReason
	for _, limitation := range m.Limitations {
		i, ok := positions[limitation.ContributorID]
		if !ok || i < last || i == last && limitation.Reason <= lastReason || !validPrivacyPortableLimitation(limitation) {
			return zero, nil, ErrInvalidPrivacyExportPortableArchive
		}
		last, lastReason = i, limitation.Reason
	}
	return m, positions, nil
}

func validPrivacyPortableLimitation(l PrivacyExportPortableLimitationV1) bool {
	if l.Reason == PrivacyExportLegalHold {
		return true
	}
	if l.Reason == PrivacyExportProviderHeld {
		switch l.ContributorID {
		case "identity/delivery", "identity/oauth", "oauth-server", "scim", "scim/organization", "sso":
			return true
		}
	}
	return false
}

// Every data owner except the existing locale journal produces a canonical
// array of source rows. Locale produces its own canonical singleton object.
// Rebuild the digest in output order without retaining a second plaintext copy.
type privacyPortablePayload struct {
	digest hash.Hash
	size   uint64
}

func (p *privacyPortablePayload) append(f PrivacyExportFragmentV1, row []byte) bool {
	var separator byte
	singleton := f.ContributorID == "identity/i18n"
	if p.digest == nil {
		p.digest = sha256.New()
		if !singleton {
			separator = '['
		}
	} else if singleton {
		return false
	} else {
		separator = ','
	}
	if separator != 0 {
		if p.size == f.ContentLength {
			return false
		}
		_, _ = p.digest.Write([]byte{separator})
		p.size++
	}
	if uint64(len(row)) > f.ContentLength-p.size {
		return false
	}
	_, _ = p.digest.Write(row)
	p.size += uint64(len(row))
	return true
}

func (p *privacyPortablePayload) matches(f PrivacyExportFragmentV1) bool {
	if p.digest == nil {
		return false
	}
	if f.ContributorID != "identity/i18n" {
		if p.size == f.ContentLength {
			return false
		}
		_, _ = p.digest.Write([]byte{']'})
		p.size++
	}
	var digest [32]byte
	_ = p.digest.Sum(digest[:0])
	return p.size == f.ContentLength && digest == f.ContentDigest
}

type privacyPortableWriter struct {
	ctx         context.Context
	sink        io.Writer
	digest      hash.Hash
	size, limit uint64
	err         error
}

func (w *privacyPortableWriter) openSection(index int) {
	w.text(`,"` + string(privacyPortableCategories[index]) + `":[`)
}

func (w *privacyPortableWriter) text(text string) { w.write([]byte(text)) }

func (w *privacyPortableWriter) write(data []byte) {
	if w.err != nil {
		return
	}
	if err := w.ctx.Err(); err != nil {
		w.err = err
		return
	}
	if uint64(len(data)) > w.limit-w.size {
		w.err = ErrInvalidPrivacyExportPortableArchive
		return
	}
	if n, err := w.sink.Write(data); err != nil || n != len(data) {
		w.err = UnavailableError{}
		return
	}
	_, _ = w.digest.Write(data)
	w.size += uint64(len(data))
}
