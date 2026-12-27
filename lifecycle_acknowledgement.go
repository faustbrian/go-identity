package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// ErrInvalidLifecycleAcknowledgement redacts invalid, noncanonical or
// unauthenticated acknowledgement data, including absent retained keys.
var ErrInvalidLifecycleAcknowledgement = errors.New("identity: invalid lifecycle acknowledgement")

// LifecycleEventProfileV1 identifies the exact event-reference representation.
// The kernel profile authenticates retained native trigger IDs; it does not
// claim that their original event wire was a canonical LifecycleEnvelopeV1.
type LifecycleEventProfileV1 string

const (
	// LifecycleEventCanonicalEnvelopeV1 binds a canonical nonzero 128-bit ID.
	LifecycleEventCanonicalEnvelopeV1 LifecycleEventProfileV1 = "canonical-envelope-v1"
	// LifecycleEventKernelLifecycleSHA256V1 binds an unchanged lowercase hash ID.
	LifecycleEventKernelLifecycleSHA256V1 LifecycleEventProfileV1 = "kernel-lifecycle-sha256-v1"
)

// LifecycleAcknowledgementStatus is the closed consumer observation, not an
// owner settlement decision. Zero and unknown strings are invalid.
type LifecycleAcknowledgementStatus string

const (
	// LifecycleAcknowledgementApplied records completed consumer mutation.
	LifecycleAcknowledgementApplied LifecycleAcknowledgementStatus = "applied"
	// LifecycleAcknowledgementNotApplicable needs the owner's applicability policy.
	LifecycleAcknowledgementNotApplicable LifecycleAcknowledgementStatus = "not-applicable"
	// LifecycleAcknowledgementPending requires reconciliation before closure.
	LifecycleAcknowledgementPending LifecycleAcknowledgementStatus = "pending"
	// LifecycleAcknowledgementLimited needs an eligible external audited waiver.
	LifecycleAcknowledgementLimited LifecycleAcknowledgementStatus = "limited"
	// LifecycleAcknowledgementOutcomeUnknown never proves completion.
	LifecycleAcknowledgementOutcomeUnknown LifecycleAcknowledgementStatus = "outcome-unknown"
)

// LifecycleAcknowledgementLimitationCode contains registered redacted outcomes,
// never provider messages or free-form diagnostic data.
type LifecycleAcknowledgementLimitationCode string

const (
	// LifecycleLimitationUnsupportedEventSchema requires schema reconciliation.
	LifecycleLimitationUnsupportedEventSchema LifecycleAcknowledgementLimitationCode = "unsupported-event-schema"
	// LifecycleLimitationVersionGap requires missing predecessor reconciliation.
	LifecycleLimitationVersionGap LifecycleAcknowledgementLimitationCode = "version-gap"
	// LifecycleLimitationConflictingDuplicate requires duplicate reconciliation.
	LifecycleLimitationConflictingDuplicate LifecycleAcknowledgementLimitationCode = "conflicting-duplicate"
	// LifecycleLimitationDependencyUnavailable does not imply external unsupportedness.
	LifecycleLimitationDependencyUnavailable LifecycleAcknowledgementLimitationCode = "dependency-unavailable"
	// LifecycleLimitationExternalOperationUnsupported still requires waiver authority.
	LifecycleLimitationExternalOperationUnsupported LifecycleAcknowledgementLimitationCode = "external-operation-unsupported"
	// LifecycleLimitationOutcomeUnknown requires authoritative outcome recovery.
	LifecycleLimitationOutcomeUnknown LifecycleAcknowledgementLimitationCode = "outcome-unknown"
)

// LifecycleAcknowledgementSpecV1 is immutable-value construction input, not
// authority. Generation, contract and event major are positive. ConsumerID is
// a 1..128-byte slash-qualified lowercase ASCII name with nonempty segments;
// each segment starts with a letter and otherwise contains letters, digits or
// hyphens. The owner must still enforce exact admitted manifest membership.
// Applied/not-applicable require positive checkpoint and mutation versions and
// no limitation; pending, limited and outcome-unknown permit zero versions.
// Event schema versions are preserved even when unknown to the consumer; this
// codec cannot authorize applying an unknown schema. OccurredAtMicroseconds is
// signed Unix microseconds, not evidence of a PostgreSQL clock or commit.
// Values contain pseudonymous scope data; formatting is redacted.
type LifecycleAcknowledgementSpecV1 struct {
	CascadeID              CascadeID
	Generation             uint64
	ConsumerID             string
	ContractVersion        uint32
	EventProfile           LifecycleEventProfileV1
	EventID                string
	EventSchemaMajor       uint16
	EventSchemaMinor       uint16
	CheckpointVersion      uint64
	MutationVersion        uint64
	Status                 LifecycleAcknowledgementStatus
	LimitationCode         LifecycleAcknowledgementLimitationCode
	OccurredAtMicroseconds int64
}

// LifecycleAcknowledgementRecordV1 is caller-owned durable metadata. Changing
// it does not change a sealed value. Only ParseLifecycleAcknowledgementV1 with
// its retained key reconstructs authenticated evidence from canonical wire.
type LifecycleAcknowledgementRecordV1 struct {
	CascadeID              CascadeID
	Generation             uint64
	ConsumerID             string
	ContractVersion        uint32
	EventProfile           LifecycleEventProfileV1
	EventID                string
	EventSchemaMajor       uint16
	EventSchemaMinor       uint16
	CheckpointVersion      uint64
	MutationVersion        uint64
	Status                 LifecycleAcknowledgementStatus
	LimitationCode         LifecycleAcknowledgementLimitationCode
	OccurredAtMicroseconds int64
	EvidenceKeyVersion     uint32
	Digest                 [32]byte
}

// LifecycleAcknowledgementV1 owns immutable, authenticated V1 metadata. Zero is
// invalid; concurrent reads are safe. It owns no IO, goroutines or resources.
// Integrity proves neither authoritative mutation/checkpoint persistence nor
// scope authorization, PostgreSQL time provenance, applicability, waiver
// eligibility, or cascade settlement. Those remain the durable owners' work.
type LifecycleAcknowledgementV1 struct {
	record *LifecycleAcknowledgementRecordV1
}

// Valid reports successful construction or verification, not current authority.
func (a LifecycleAcknowledgementV1) Valid() bool { return a.record != nil }

// Record returns a caller-owned copy; zero returns an invalid empty record.
func (a LifecycleAcknowledgementV1) Record() LifecycleAcknowledgementRecordV1 {
	if a.record == nil {
		return LifecycleAcknowledgementRecordV1{}
	}
	return *a.record
}

// MarshalBinary returns owned deterministic CBOR bytes for verified V1 values.
// Zero values fail closed. It neither renews evidence nor selects another key.
func (a LifecycleAcknowledgementV1) MarshalBinary() ([]byte, error) {
	if !a.Valid() {
		return nil, ErrInvalidLifecycleAcknowledgement
	}
	return lifecycleAcknowledgementCBOR(*a.record, true), nil
}

// LifecycleAcknowledgementEvidenceKey owns a copied independent 256-bit HMAC
// key with a positive version. Zero is invalid; concurrent reads are safe.
// Retain old versions through lifecycle.ack_retention without re-MACing records.
// Key possession is trusted sealing authority, not caller-supplied request data.
// Formatting is redacted and serialization is rejected. Go cannot guarantee
// zeroization of immutable copies; secret lifetime remains composition-owned.
type LifecycleAcknowledgementEvidenceKey struct {
	version uint32
	key     [32]byte
}

// NewLifecycleAcknowledgementEvidenceKey validates nonzero material and positive
// version, not entropy, provenance, permission or correct retention policy.
func NewLifecycleAcknowledgementEvidenceKey(version uint32, material [32]byte) (LifecycleAcknowledgementEvidenceKey, error) {
	if version == 0 || material == [32]byte{} {
		return LifecycleAcknowledgementEvidenceKey{}, ErrInvalidLifecycleAcknowledgement
	}
	return LifecycleAcknowledgementEvidenceKey{version: version, key: material}, nil
}

// SameMaterial reports, in constant time, whether k and other hold the same
// key material, whatever their versions: a holder of either can seal under
// the other's version, so two owners that must not seal for each other need
// distinct material. A zero key on either side reports false.
func (k LifecycleAcknowledgementEvidenceKey) SameMaterial(other LifecycleAcknowledgementEvidenceKey) bool {
	if !k.valid() || !other.valid() {
		return false
	}
	return subtle.ConstantTimeCompare(k.key[:], other.key[:]) == 1
}

func (k LifecycleAcknowledgementEvidenceKey) valid() bool {
	return k.version > 0 && k.key != [32]byte{}
}

// SealLifecycleAcknowledgementV1 validates and copies the closed observation,
// authenticating its exact trigger profile and evidence-key version. No IO,
// authorization, persistence, closure or event application occurs.
func SealLifecycleAcknowledgementV1(spec LifecycleAcknowledgementSpecV1, key LifecycleAcknowledgementEvidenceKey) (LifecycleAcknowledgementV1, error) {
	if !key.valid() || !validLifecycleAcknowledgementSpecV1(spec) {
		return LifecycleAcknowledgementV1{}, ErrInvalidLifecycleAcknowledgement
	}
	record := LifecycleAcknowledgementRecordV1{
		CascadeID: spec.CascadeID, Generation: spec.Generation,
		ConsumerID: spec.ConsumerID, ContractVersion: spec.ContractVersion,
		EventProfile: spec.EventProfile, EventID: spec.EventID,
		EventSchemaMajor: spec.EventSchemaMajor, EventSchemaMinor: spec.EventSchemaMinor,
		CheckpointVersion: spec.CheckpointVersion, MutationVersion: spec.MutationVersion,
		Status: spec.Status, LimitationCode: spec.LimitationCode,
		OccurredAtMicroseconds: spec.OccurredAtMicroseconds, EvidenceKeyVersion: key.version,
	}
	record.Digest = key.mac(record)
	return LifecycleAcknowledgementV1{record: &record}, nil
}

// ParseLifecycleAcknowledgementV1 accepts at most 1024 bytes of exact V1
// deterministic CBOR and verifies its HMAC using its exact retained key. It
// rejects non-shortest integers/lengths, indefinite/map/tag forms, invalid UTF-8,
// unknown profiles/status/codes, trailing bytes and mismatched keys. Event
// schema versions remain intact; successful parsing grants no apply authority.
// Caller-owned wire must not be mutated concurrently. The result has no aliases.
func ParseLifecycleAcknowledgementV1(wire []byte, key LifecycleAcknowledgementEvidenceKey) (LifecycleAcknowledgementV1, error) {
	if !key.valid() || len(wire) == 0 || len(wire) > 1024 {
		return LifecycleAcknowledgementV1{}, ErrInvalidLifecycleAcknowledgement
	}
	reader := lifecycleAcknowledgementReader{wire: wire, valid: true}
	if reader.head(4) != 16 || reader.unsigned() != 1 {
		return LifecycleAcknowledgementV1{}, ErrInvalidLifecycleAcknowledgement
	}
	spec := LifecycleAcknowledgementSpecV1{
		CascadeID: CascadeID(reader.text(22)), Generation: reader.unsigned(),
		ConsumerID: reader.text(128), ContractVersion: reader.uint32(),
		EventProfile: LifecycleEventProfileV1(reader.text(32)), EventID: reader.text(64),
		EventSchemaMajor: reader.uint16(), EventSchemaMinor: reader.uint16(),
		CheckpointVersion: reader.unsigned(), MutationVersion: reader.unsigned(),
		Status:                 LifecycleAcknowledgementStatus(reader.text(16)),
		LimitationCode:         LifecycleAcknowledgementLimitationCode(reader.text(32)),
		OccurredAtMicroseconds: reader.signed(),
	}
	version := reader.uint32()
	digest := reader.digest()
	if !reader.valid || reader.position != len(wire) || version != key.version {
		return LifecycleAcknowledgementV1{}, ErrInvalidLifecycleAcknowledgement
	}
	verified, err := SealLifecycleAcknowledgementV1(spec, key)
	if err != nil || !hmac.Equal(verified.record.Digest[:], digest[:]) {
		return LifecycleAcknowledgementV1{}, ErrInvalidLifecycleAcknowledgement
	}
	return verified, nil
}

func validLifecycleAcknowledgementSpecV1(spec LifecycleAcknowledgementSpecV1) bool {
	if _, err := ParseCascadeID(string(spec.CascadeID)); err != nil {
		return false
	}
	if spec.Generation == 0 || spec.ContractVersion == 0 || spec.EventSchemaMajor == 0 || !validLifecycleConsumerID(spec.ConsumerID) {
		return false
	}
	switch spec.EventProfile {
	case LifecycleEventCanonicalEnvelopeV1:
		if _, valid := decodeID(spec.EventID); !valid {
			return false
		}
	case LifecycleEventKernelLifecycleSHA256V1:
		if !validLifecycleKernelEventID(spec.EventID) {
			return false
		}
	default:
		return false
	}

	// LIFECYCLE_CASCADES.md and LIFECYCLE_CONSUMERS.md distinguish known local
	// completion, retryable reconciliation, and external waiver eligibility.
	// Outages and unknown outcomes must never masquerade as unsupported work.
	switch spec.Status {
	case LifecycleAcknowledgementApplied, LifecycleAcknowledgementNotApplicable:
		return spec.CheckpointVersion > 0 && spec.MutationVersion > 0 && spec.LimitationCode == ""
	case LifecycleAcknowledgementPending:
		switch spec.LimitationCode {
		case LifecycleLimitationUnsupportedEventSchema, LifecycleLimitationVersionGap,
			LifecycleLimitationConflictingDuplicate, LifecycleLimitationDependencyUnavailable:
			return true
		}
	case LifecycleAcknowledgementLimited:
		return spec.LimitationCode == LifecycleLimitationExternalOperationUnsupported
	case LifecycleAcknowledgementOutcomeUnknown:
		return spec.LimitationCode == LifecycleLimitationOutcomeUnknown
	}
	return false
}

func validLifecycleConsumerID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	segmentStart := true
	for i := range len(id) {
		c := id[i]
		if c == '/' {
			if segmentStart {
				return false
			}
			segmentStart = true
			continue
		}
		letter := c >= 'a' && c <= 'z'
		if segmentStart {
			if !letter {
				return false
			}
		} else {
			digit := c >= '0' && c <= '9'
			if !letter && !digit && c != '-' {
				return false
			}
		}
		segmentStart = false
	}
	return !segmentStart
}

func validLifecycleKernelEventID(id string) bool {
	if len(id) != 64 {
		return false
	}
	nonzero := false
	for i := range len(id) {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func (k LifecycleAcknowledgementEvidenceKey) mac(record LifecycleAcknowledgementRecordV1) [32]byte {
	mac := hmac.New(sha256.New, k.key[:])
	_, _ = mac.Write([]byte("identity-lifecycle-ack-v1\x00"))
	_, _ = mac.Write(lifecycleAcknowledgementCBOR(record, false))
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest
}

// V1 declares a fixed 16-member definite tuple in this exact order. The MAC
// profile omits only the final digest (15 members); the key version is bound.
// Existing privacy encoders implement the same RFC 8949 shortest-head rules.
func lifecycleAcknowledgementCBOR(record LifecycleAcknowledgementRecordV1, includeDigest bool) []byte {
	count := uint64(15)
	if includeDigest {
		count = 16
	}
	wire := privacyCBORHead(nil, 4, count)
	wire = privacyCBORHead(wire, 0, 1)
	wire = privacyCBORText(wire, string(record.CascadeID))
	wire = privacyCBORHead(wire, 0, record.Generation)
	wire = privacyCBORText(wire, record.ConsumerID)
	wire = privacyCBORHead(wire, 0, uint64(record.ContractVersion))
	wire = privacyCBORText(wire, string(record.EventProfile))
	wire = privacyCBORText(wire, record.EventID)
	wire = privacyCBORHead(wire, 0, uint64(record.EventSchemaMajor))
	wire = privacyCBORHead(wire, 0, uint64(record.EventSchemaMinor))
	wire = privacyCBORHead(wire, 0, record.CheckpointVersion)
	wire = privacyCBORHead(wire, 0, record.MutationVersion)
	wire = privacyCBORText(wire, string(record.Status))
	wire = privacyCBORText(wire, string(record.LimitationCode))
	if record.OccurredAtMicroseconds < 0 {
		wire = privacyCBORHead(wire, 1, uint64(-(record.OccurredAtMicroseconds + 1)))
	} else {
		wire = privacyCBORHead(wire, 0, uint64(record.OccurredAtMicroseconds))
	}
	wire = privacyCBORHead(wire, 0, uint64(record.EvidenceKeyVersion))
	if includeDigest {
		wire = append(privacyCBORHead(wire, 2, 32), record.Digest[:]...)
	}
	return wire
}

// The reader bounds every length before slicing and preserves failure state.
// It accepts only the expected major type and RFC 8949 preferred head width.
type lifecycleAcknowledgementReader struct {
	wire     []byte
	position int
	valid    bool
}

func (r *lifecycleAcknowledgementReader) head(major byte) uint64 {
	if !r.valid || r.position >= len(r.wire) {
		r.valid = false
		return 0
	}
	head := r.wire[r.position]
	r.position++
	if head>>5 != major {
		r.valid = false
		return 0
	}
	additional := head & 31
	if additional < 24 {
		return uint64(additional)
	}
	var width int
	var minimum uint64
	switch additional {
	case 24:
		width, minimum = 1, 24
	case 25:
		width, minimum = 2, 1<<8
	case 26:
		width, minimum = 4, 1<<16
	case 27:
		width, minimum = 8, 1<<32
	default:
		r.valid = false
		return 0
	}
	if len(r.wire)-r.position < width {
		r.valid = false
		return 0
	}
	value := r.wire[r.position : r.position+width]
	r.position += width
	var n uint64
	switch width {
	case 1:
		n = uint64(value[0])
	case 2:
		n = uint64(binary.BigEndian.Uint16(value))
	case 4:
		n = uint64(binary.BigEndian.Uint32(value))
	case 8:
		n = binary.BigEndian.Uint64(value)
	}
	if n < minimum {
		r.valid = false
	}
	return n
}

func (r *lifecycleAcknowledgementReader) unsigned() uint64 { return r.head(0) }

func (r *lifecycleAcknowledgementReader) uint16() uint16 {
	n := r.unsigned()
	if n > math.MaxUint16 {
		r.valid = false
		return 0
	}
	return uint16(n)
}

func (r *lifecycleAcknowledgementReader) uint32() uint32 {
	n := r.unsigned()
	if n > math.MaxUint32 {
		r.valid = false
		return 0
	}
	return uint32(n)
}

func (r *lifecycleAcknowledgementReader) signed() int64 {
	if !r.valid || r.position >= len(r.wire) {
		r.valid = false
		return 0
	}
	major := r.wire[r.position] >> 5
	if major != 0 && major != 1 {
		r.valid = false
		return 0
	}
	n := r.head(major)
	if n > math.MaxInt64 {
		r.valid = false
		return 0
	}
	if major == 1 {
		return -int64(n) - 1
	}
	return int64(n)
}

func (r *lifecycleAcknowledgementReader) text(maximum int) string {
	n := r.head(3)
	if !r.valid || n > uint64(maximum) || n > uint64(len(r.wire)-r.position) {
		r.valid = false
		return ""
	}
	value := r.wire[r.position : r.position+int(n)]
	r.position += int(n)
	if !utf8.Valid(value) {
		r.valid = false
		return ""
	}
	return string(value)
}

func (r *lifecycleAcknowledgementReader) digest() [32]byte {
	n := r.head(2)
	var digest [32]byte
	if !r.valid || n != 32 || len(r.wire)-r.position < 32 {
		r.valid = false
		return digest
	}
	copy(digest[:], r.wire[r.position:r.position+32])
	r.position += 32
	return digest
}

// Format redacts key material and version for every formatting verb.
func (LifecycleAcknowledgementEvidenceKey) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("identity.LifecycleAcknowledgementEvidenceKey(redacted)"))
}

// MarshalBinary rejects secret serialization, including for zero values.
func (LifecycleAcknowledgementEvidenceKey) MarshalBinary() ([]byte, error) {
	return nil, ErrInvalidLifecycleAcknowledgement
}

// MarshalText rejects secret serialization, including for zero values.
func (LifecycleAcknowledgementEvidenceKey) MarshalText() ([]byte, error) {
	return nil, ErrInvalidLifecycleAcknowledgement
}

// MarshalJSON rejects secret serialization, including for zero values.
func (LifecycleAcknowledgementEvidenceKey) MarshalJSON() ([]byte, error) {
	return nil, ErrInvalidLifecycleAcknowledgement
}

// GobEncode rejects secret serialization, including for zero values.
func (LifecycleAcknowledgementEvidenceKey) GobEncode() ([]byte, error) {
	return nil, ErrInvalidLifecycleAcknowledgement
}

// Format redacts pseudonymous cascade and event scope for every verb.
func (LifecycleAcknowledgementV1) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("identity.LifecycleAcknowledgementV1(redacted)"))
}

// Format redacts pseudonymous construction input for every verb.
func (LifecycleAcknowledgementSpecV1) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("identity.LifecycleAcknowledgementSpecV1(redacted)"))
}

// Format redacts caller-owned durable acknowledgement metadata for every verb.
func (LifecycleAcknowledgementRecordV1) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("identity.LifecycleAcknowledgementRecordV1(redacted)"))
}
