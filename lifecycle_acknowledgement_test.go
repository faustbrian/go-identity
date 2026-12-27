package identity

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
)

func lifecycleAcknowledgementFixture(t *testing.T) (LifecycleAcknowledgementSpecV1, LifecycleAcknowledgementEvidenceKey, [32]byte) {
	t.Helper()
	material := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	key, err := NewLifecycleAcknowledgementEvidenceKey(7, material)
	if err != nil {
		t.Fatal(err)
	}
	return LifecycleAcknowledgementSpecV1{
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1,
		ConsumerID: "identity/session", ContractVersion: 1,
		EventProfile: LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg",
		EventSchemaMajor: 1, EventSchemaMinor: 0, CheckpointVersion: 2, MutationVersion: 3,
		Status: LifecycleAcknowledgementApplied, OccurredAtMicroseconds: -1,
	}, key, material
}

// This literal is independent of the production encoder. The MAC input omits
// only the final digest member and therefore has a fifteen-element array head.
func lifecycleAcknowledgementGoldenUnsigned() []byte {
	return []byte("\x8f\x01\x76AQEBAQEBAQEBAQEBAQEBAQ\x01\x70identity/session\x01" +
		"\x75canonical-envelope-v1\x76AgICAgICAgICAgICAgICAg\x01\x00\x02\x03\x67applied\x60\x20\x07")
}

func lifecycleAcknowledgementIndependentWire(unsigned []byte, material [32]byte) []byte {
	mac := hmac.New(sha256.New, material[:])
	_, _ = mac.Write([]byte("identity-lifecycle-ack-v1\x00"))
	_, _ = mac.Write(unsigned)
	wire := bytes.Clone(unsigned)
	wire[0] = 0x90
	wire = append(wire, 0x58, 0x20)
	return append(wire, mac.Sum(nil)...)
}

func TestLifecycleAcknowledgementCanonicalGoldenAndImmutableRecord(t *testing.T) {
	spec, key, material := lifecycleAcknowledgementFixture(t)
	want := lifecycleAcknowledgementIndependentWire(lifecycleAcknowledgementGoldenUnsigned(), material)
	sealed, err := SealLifecycleAcknowledgementV1(spec, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || !bytes.Equal(wire, want) {
		t.Fatal("canonical wire differs from independent V1 tuple", err)
	}
	parsed, err := ParseLifecycleAcknowledgementV1(want, key)
	if err != nil || !parsed.Valid() || parsed.Record() != sealed.Record() {
		t.Fatal("independent canonical wire did not verify", err)
	}
	record := parsed.Record()
	record.ConsumerID = "audit"
	record.Digest[0] ^= 1
	wire[0] ^= 1
	if parsed.Record() != sealed.Record() {
		t.Fatal("record or wire alias changed immutable acknowledgement")
	}
	if _, err := (LifecycleAcknowledgementV1{}).MarshalBinary(); err == nil {
		t.Fatal("zero acknowledgement serialized")
	}
}

func TestLifecycleAcknowledgementBothEventProfilesAndUnknownVersions(t *testing.T) {
	for _, profile := range []LifecycleEventProfileV1{LifecycleEventCanonicalEnvelopeV1, LifecycleEventKernelLifecycleSHA256V1} {
		t.Run(string(profile), func(t *testing.T) {
			spec, key, _ := lifecycleAcknowledgementFixture(t)
			spec.EventProfile = profile
			if profile == LifecycleEventKernelLifecycleSHA256V1 {
				spec.EventID = strings.Repeat("ab", 32)
			}
			spec.Generation, spec.CheckpointVersion, spec.MutationVersion = math.MaxUint64, math.MaxUint64, math.MaxUint64
			spec.ContractVersion, spec.EventSchemaMajor, spec.EventSchemaMinor = math.MaxUint32, math.MaxUint16, math.MaxUint16
			spec.Status, spec.LimitationCode = LifecycleAcknowledgementPending, LifecycleLimitationUnsupportedEventSchema
			sealed, err := SealLifecycleAcknowledgementV1(spec, key)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := sealed.MarshalBinary()
			parsed, err := ParseLifecycleAcknowledgementV1(wire, key)
			if err != nil || parsed.Record() != sealed.Record() || parsed.Record().EventID != spec.EventID {
				t.Fatal("profile or unknown event version was changed", err)
			}
		})
	}
}

func TestLifecycleAcknowledgementPreservesSignedOccurrenceDomain(t *testing.T) {
	for _, occurred := range []int64{math.MinInt64, -1, 0, 1, math.MaxInt64} {
		spec, key, _ := lifecycleAcknowledgementFixture(t)
		spec.OccurredAtMicroseconds = occurred
		sealed, err := SealLifecycleAcknowledgementV1(spec, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := sealed.MarshalBinary()
		parsed, err := ParseLifecycleAcknowledgementV1(wire, key)
		if err != nil || parsed.Record().OccurredAtMicroseconds != occurred {
			t.Fatal("signed occurrence was narrowed or changed", err)
		}
	}
}

func TestLifecycleAcknowledgementClosedStatusAndLimitationTable(t *testing.T) {
	for _, tc := range []struct {
		status LifecycleAcknowledgementStatus
		code   LifecycleAcknowledgementLimitationCode
	}{
		{LifecycleAcknowledgementApplied, ""},
		{LifecycleAcknowledgementNotApplicable, ""},
		{LifecycleAcknowledgementPending, LifecycleLimitationUnsupportedEventSchema},
		{LifecycleAcknowledgementPending, LifecycleLimitationVersionGap},
		{LifecycleAcknowledgementPending, LifecycleLimitationConflictingDuplicate},
		{LifecycleAcknowledgementPending, LifecycleLimitationDependencyUnavailable},
		{LifecycleAcknowledgementLimited, LifecycleLimitationExternalOperationUnsupported},
		{LifecycleAcknowledgementOutcomeUnknown, LifecycleLimitationOutcomeUnknown},
	} {
		t.Run(string(tc.status)+"/"+string(tc.code), func(t *testing.T) {
			spec, key, _ := lifecycleAcknowledgementFixture(t)
			spec.Status, spec.LimitationCode = tc.status, tc.code
			if tc.status != LifecycleAcknowledgementApplied && tc.status != LifecycleAcknowledgementNotApplicable {
				spec.CheckpointVersion, spec.MutationVersion = 0, 0
			}
			sealed, err := SealLifecycleAcknowledgementV1(spec, key)
			if err != nil {
				t.Fatal("registered result rejected", err)
			}
			wire, _ := sealed.MarshalBinary()
			if _, err := ParseLifecycleAcknowledgementV1(wire, key); err != nil {
				t.Fatal("registered result did not round-trip", err)
			}
		})
	}
}

func TestLifecycleAcknowledgementRejectsInvalidSpecs(t *testing.T) {
	for name, mutate := range map[string]func(*LifecycleAcknowledgementSpecV1){
		"zero cascade":         func(s *LifecycleAcknowledgementSpecV1) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"noncanonical cascade": func(s *LifecycleAcknowledgementSpecV1) { s.CascadeID = "AQEBAQEBAQEBAQEBAQEBAR" },
		"zero generation":      func(s *LifecycleAcknowledgementSpecV1) { s.Generation = 0 },
		"zero contract":        func(s *LifecycleAcknowledgementSpecV1) { s.ContractVersion = 0 },
		"free form consumer":   func(s *LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/person@example.com" },
		"empty segment":        func(s *LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity//session" },
		"relative consumer":    func(s *LifecycleAcknowledgementSpecV1) { s.ConsumerID = "../session" },
		"oversized consumer":   func(s *LifecycleAcknowledgementSpecV1) { s.ConsumerID = strings.Repeat("a", 129) },
		"invalid UTF8":         func(s *LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/\xff" },
		"zero event":           func(s *LifecycleAcknowledgementSpecV1) { s.EventID = "AAAAAAAAAAAAAAAAAAAAAA" },
		"unknown profile":      func(s *LifecycleAcknowledgementSpecV1) { s.EventProfile = "unknown" },
		"wrong profile":        func(s *LifecycleAcknowledgementSpecV1) { s.EventProfile = LifecycleEventKernelLifecycleSHA256V1 },
		"uppercase native id": func(s *LifecycleAcknowledgementSpecV1) {
			s.EventProfile, s.EventID = LifecycleEventKernelLifecycleSHA256V1, strings.Repeat("AB", 32)
		},
		"zero native id": func(s *LifecycleAcknowledgementSpecV1) {
			s.EventProfile, s.EventID = LifecycleEventKernelLifecycleSHA256V1, strings.Repeat("0", 64)
		},
		"zero event major":      func(s *LifecycleAcknowledgementSpecV1) { s.EventSchemaMajor = 0 },
		"missing checkpoint":    func(s *LifecycleAcknowledgementSpecV1) { s.CheckpointVersion = 0 },
		"missing mutation":      func(s *LifecycleAcknowledgementSpecV1) { s.MutationVersion = 0 },
		"unknown status":        func(s *LifecycleAcknowledgementSpecV1) { s.Status = "done" },
		"terminal limitation":   func(s *LifecycleAcknowledgementSpecV1) { s.LimitationCode = LifecycleLimitationOutcomeUnknown },
		"pending no limitation": func(s *LifecycleAcknowledgementSpecV1) { s.Status = LifecycleAcknowledgementPending },
		"pending external limitation": func(s *LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode = LifecycleAcknowledgementPending, LifecycleLimitationExternalOperationUnsupported
		},
		"limited outage": func(s *LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode = LifecycleAcknowledgementLimited, LifecycleLimitationDependencyUnavailable
		},
		"unknown conflict": func(s *LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode = LifecycleAcknowledgementOutcomeUnknown, LifecycleLimitationConflictingDuplicate
		},
		"free form limitation": func(s *LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode = LifecycleAcknowledgementPending, "provider returned password=secret"
		},
	} {
		t.Run(name, func(t *testing.T) {
			spec, key, _ := lifecycleAcknowledgementFixture(t)
			mutate(&spec)
			if _, err := SealLifecycleAcknowledgementV1(spec, key); err == nil {
				t.Fatal("invalid specification accepted")
			}
		})
	}
}

func TestLifecycleAcknowledgementRejectsMalformedAndNoncanonicalCBOR(t *testing.T) {
	_, key, material := lifecycleAcknowledgementFixture(t)
	unsigned := lifecycleAcknowledgementGoldenUnsigned()
	valid := lifecycleAcknowledgementIndependentWire(unsigned, material)
	nonshortVersion := append([]byte{0x8f, 0x18, 0x01}, unsigned[2:]...)
	nonshortText := append([]byte{0x8f, 0x01, 0x78, 0x16}, unsigned[3:]...)
	nonshortNegativeTime := append(bytes.Clone(unsigned[:len(unsigned)-2]), 0x38, 0x00, 0x07)
	invalidUTF8 := bytes.Clone(unsigned)
	invalidUTF8[3] = 0xff
	invalidConsumer := bytes.Replace(unsigned, []byte("identity/session"), []byte("identity@session"), 1)
	unknownProfile := bytes.Replace(unsigned, []byte("canonical-envelope-v1"), []byte("canonical-envelope-v2"), 1)
	unknownStatus := bytes.Replace(unsigned, []byte("applied"), []byte("closed!"), 1)
	zeroEventMajor := bytes.Replace(unsigned, []byte("AgICAgICAgICAgICAgICAg\x01\x00"), []byte("AgICAgICAgICAgICAgICAg\x00\x00"), 1)
	overflowEventMajor := bytes.Replace(unsigned, []byte("AgICAgICAgICAgICAgICAg\x01\x00"), []byte("AgICAgICAgICAgICAgICAg\x1a\x00\x01\x00\x00\x00"), 1)
	oversizedTextHead := append([]byte{0x8f, 0x01, 0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, unsigned[3:]...)
	for name, wire := range map[string][]byte{
		"empty":                       nil,
		"truncated":                   valid[:len(valid)-1],
		"trailing":                    append(bytes.Clone(valid), 0x00),
		"map":                         {0xa0},
		"duplicate map":               {0xa2, 0x01, 0x01, 0x01, 0x01},
		"indefinite":                  append([]byte{0x9f}, valid[1:]...),
		"wrong tuple length":          append([]byte{0x91}, valid[1:]...),
		"nonshort version":            lifecycleAcknowledgementIndependentWire(nonshortVersion, material),
		"nonshort text":               lifecycleAcknowledgementIndependentWire(nonshortText, material),
		"nonshort negative time":      lifecycleAcknowledgementIndependentWire(nonshortNegativeTime, material),
		"invalid UTF8":                lifecycleAcknowledgementIndependentWire(invalidUTF8, material),
		"invalid signed consumer":     lifecycleAcknowledgementIndependentWire(invalidConsumer, material),
		"unknown signed profile":      lifecycleAcknowledgementIndependentWire(unknownProfile, material),
		"unknown signed status":       lifecycleAcknowledgementIndependentWire(unknownStatus, material),
		"zero signed event major":     lifecycleAcknowledgementIndependentWire(zeroEventMajor, material),
		"overflow signed event major": lifecycleAcknowledgementIndependentWire(overflowEventMajor, material),
		"unbounded text allocation":   lifecycleAcknowledgementIndependentWire(oversizedTextHead, material),
		"oversized":                   bytes.Repeat([]byte{0}, 1025),
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := ParseLifecycleAcknowledgementV1(wire, key)
			if err == nil || parsed.Valid() {
				t.Fatal("malformed or noncanonical wire accepted")
			}
		})
	}
}

func FuzzLifecycleAcknowledgementV1(f *testing.F) {
	material := [32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	key, _ := NewLifecycleAcknowledgementEvidenceKey(7, material)
	canonical := lifecycleAcknowledgementIndependentWire(lifecycleAcknowledgementGoldenUnsigned(), material)
	f.Add(canonical)
	f.Add(append(bytes.Clone(canonical), 0))
	f.Add([]byte{0x9f, 0x01, 0xff})
	f.Add([]byte{0xa2, 0x01, 0x01, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, wire []byte) {
		acknowledgement, err := ParseLifecycleAcknowledgementV1(wire, key)
		if err != nil {
			if acknowledgement.Valid() {
				t.Fatal("parse failure returned valid evidence")
			}
			return
		}
		reencoded, err := acknowledgement.MarshalBinary()
		if err != nil || !bytes.Equal(reencoded, wire) {
			t.Fatal("parser accepted a noncanonical representation", err)
		}
	})
}

func TestLifecycleAcknowledgementAuthenticatesEveryFieldAndKeyVersion(t *testing.T) {
	_, key, material := lifecycleAcknowledgementFixture(t)
	wire := lifecycleAcknowledgementIndependentWire(lifecycleAcknowledgementGoldenUnsigned(), material)
	// Every changed byte includes syntax, identities, counters, profile, status,
	// occurrence time, retained key version, and the digest itself.
	for i := range wire {
		changed := bytes.Clone(wire)
		changed[i] ^= 1
		if _, err := ParseLifecycleAcknowledgementV1(changed, key); err == nil {
			t.Fatalf("byte %d substitution accepted", i)
		}
	}
	otherVersion, _ := NewLifecycleAcknowledgementEvidenceKey(8, material)
	otherMaterial, _ := NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{99})
	for _, wrong := range []LifecycleAcknowledgementEvidenceKey{{}, otherVersion, otherMaterial} {
		if _, err := ParseLifecycleAcknowledgementV1(wire, wrong); err == nil {
			t.Fatal("wrong or missing key accepted")
		}
	}
	changedVersion := lifecycleAcknowledgementGoldenUnsigned()
	changedVersion[len(changedVersion)-1] = 8
	if _, err := ParseLifecycleAcknowledgementV1(lifecycleAcknowledgementIndependentWire(changedVersion, material), key); err == nil {
		t.Fatal("authenticated different retained key version accepted")
	}
}

func TestLifecycleAcknowledgementEvidenceKeyRedactionAndSerializationDenial(t *testing.T) {
	spec, key, material := lifecycleAcknowledgementFixture(t)
	if _, err := NewLifecycleAcknowledgementEvidenceKey(0, material); err == nil {
		t.Fatal("zero key version accepted")
	}
	if _, err := NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{}); err == nil {
		t.Fatal("zero key material accepted")
	}
	if _, err := SealLifecycleAcknowledgementV1(spec, LifecycleAcknowledgementEvidenceKey{}); err == nil {
		t.Fatal("zero key sealed evidence")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		if got := fmt.Sprintf(format, key); got != "identity.LifecycleAcknowledgementEvidenceKey(redacted)" {
			t.Fatal("key formatting disclosed metadata or secret")
		}
	}
	if _, err := key.MarshalBinary(); err == nil {
		t.Fatal("key binary serialization accepted")
	}
	if _, err := key.MarshalText(); err == nil {
		t.Fatal("key text serialization accepted")
	}
	if _, err := json.Marshal(key); err == nil {
		t.Fatal("key JSON serialization accepted")
	}
	var encoded bytes.Buffer
	if err := gob.NewEncoder(&encoded).Encode(key); err == nil {
		t.Fatal("key gob serialization accepted")
	}
	sealed, _ := SealLifecycleAcknowledgementV1(spec, key)
	for _, value := range []any{spec, sealed, sealed.Record()} {
		if strings.Contains(fmt.Sprintf("%#v", value), string(spec.CascadeID)) {
			t.Fatal("acknowledgement formatting disclosed scope")
		}
	}
}

func TestLifecycleAcknowledgementEvidenceKeySameMaterialIgnoresVersion(t *testing.T) {
	_, key, material := lifecycleAcknowledgementFixture(t)
	otherVersion, err := NewLifecycleAcknowledgementEvidenceKey(8, material)
	if err != nil {
		t.Fatal(err)
	}
	otherMaterial, err := NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{99})
	if err != nil {
		t.Fatal(err)
	}
	if !key.SameMaterial(key) || !key.SameMaterial(otherVersion) || !otherVersion.SameMaterial(key) {
		t.Fatal("the same material under another version was not reported")
	}
	if key.SameMaterial(otherMaterial) || otherMaterial.SameMaterial(key) {
		t.Fatal("different material was reported as the same")
	}
	var zero LifecycleAcknowledgementEvidenceKey
	if key.SameMaterial(zero) || zero.SameMaterial(key) || zero.SameMaterial(zero) {
		t.Fatal("a zero key reported shared material")
	}
}
