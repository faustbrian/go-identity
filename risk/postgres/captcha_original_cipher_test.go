package postgres

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

type captchaOriginalCipherFixture struct {
	cipher   recordCipher
	binding  identity.CommandBinding
	issue    risk.CaptchaEvidenceIssue
	key      risk.EvidenceKey
	record   risk.CaptchaEvidenceRecord
	metadata risk.CaptchaEvidenceRecord
	encoded  []byte
}

func newCaptchaOriginalCipherFixture(t *testing.T, versions ...uint32) captchaOriginalCipherFixture {
	t.Helper()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	issue, key, _ := captchaConfiguredFixture(t, captchaFlowFixture(), now, versions...)
	command, err := MapCaptchaIssue(issue, captchaCommandBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	feature, ok := command.Feature()
	if !ok {
		t.Fatal("issue fixture lost native feature binding")
	}
	record, err := issue.Materialize(now.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	wrappingKey := strings.Repeat("w", 128)
	cipher, err := newRecordCipher(map[string][]byte{wrappingKey: bytes.Repeat([]byte{0x71}, 32)}, wrappingKey)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := cipher.sealCaptchaWithOriginal(t.Context(), feature.Binding, record, issue)
	if err != nil {
		t.Fatal("original custody seal failed", err)
	}
	metadata := record
	metadata.Reference = risk.CaptchaEvidenceRef{}
	return captchaOriginalCipherFixture{cipher: cipher, binding: feature.Binding, issue: issue, key: key, record: record, metadata: metadata, encoded: encoded}
}

func TestCaptchaOriginalCipherFitsExistingBoundAndPreservesSignedAliases(t *testing.T) {
	for _, tc := range []struct {
		name     string
		original []uint32
		current  []uint32
	}{
		{"extended", []uint32{1}, []uint32{2, 1}},
		{"sixteen-replaced", []uint32{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}, []uint32{32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCaptchaOriginalCipherFixture(t, tc.original...)
			if len(f.encoded) < 100 || len(f.encoded) > 1024 || bytes.Contains(f.encoded, []byte(f.record.Reference.Reveal())) {
				t.Fatal("original custody is plaintext or exceeds existing ciphertext column bound")
			}
			current, _, _ := captchaConfiguredFixture(t, captchaFlowFixture(), f.issue.Prepared().PreparedAt, tc.current...)
			intent := current.Prepared().Binding
			if intent.IntentDigest != f.issue.Prepared().Binding.IntentDigest || reflect.DeepEqual(intent.Replay.Keys, f.issue.Prepared().Binding.Replay.Keys) {
				t.Fatal("rotation fixture did not preserve independent intent while changing aliases")
			}
			recovered, original, err := f.cipher.openCaptchaWithOriginal(t.Context(), f.binding, f.metadata, f.encoded, intent)
			if err != nil || recovered != f.record || original.Signature == ([32]byte{}) || !reflect.DeepEqual(original, f.issue.Prepared()) {
				t.Fatal("decryption regenerated original signed custody from current replay aliases", err)
			}
			restored, err := f.key.RestoreCaptchaIssue(original)
			if err != nil {
				t.Fatal("decrypted original no longer authenticates", err)
			}
			materialized, err := restored.Materialize(f.record.IssuedAt)
			if err != nil || materialized != f.record {
				t.Fatal("decrypted original no longer produces exact recorded bearer", err)
			}
			ordinary, err := f.cipher.openCaptcha(t.Context(), f.binding, f.metadata, f.encoded)
			if err != nil || ordinary != f.record {
				t.Fatal("new reader lost ordinary record compatibility", err)
			}
		})
	}
}

func TestCaptchaOriginalCipherReadsLegacyRecordWithoutInventingCustody(t *testing.T) {
	f := newCaptchaOriginalCipherFixture(t, 1)
	legacy, err := f.cipher.sealCaptcha(t.Context(), f.binding, f.record)
	if err != nil {
		t.Fatal(err)
	}
	recovered, original, err := f.cipher.openCaptchaWithOriginal(t.Context(), f.binding, f.metadata, legacy, f.issue.Prepared().Binding)
	if err != nil || recovered != f.record || !reflect.DeepEqual(original, risk.PreparedCaptchaEvidence{}) {
		t.Fatal("legacy ciphertext lost record or invented signed original custody", err)
	}
}

func TestCaptchaOriginalCipherRejectsSubstitutedBindingRecordAndIntent(t *testing.T) {
	f := newCaptchaOriginalCipherFixture(t, 2, 1)
	for _, tc := range []struct {
		name   string
		change func(*identity.CommandBinding)
	}{
		{"tenant", func(b *identity.CommandBinding) { b.TenantID = "other" }},
		{"actor", func(b *identity.CommandBinding) { b.ActorID = "other" }},
		{"command", func(b *identity.CommandBinding) {
			b.CommandID = "AgICAgICAgICAgICAgICAg"
			b.RecordID = string(b.CommandID)
		}},
		{"anonymous-flow", func(b *identity.CommandBinding) { b.AnonymousFlowID = "other" }},
	} {
		t.Run("binding-"+tc.name, func(t *testing.T) {
			binding := f.binding
			tc.change(&binding)
			record, original, err := f.cipher.openCaptchaWithOriginal(t.Context(), binding, f.metadata, f.encoded, f.issue.Prepared().Binding)
			if err == nil || record != (risk.CaptchaEvidenceRecord{}) || !reflect.DeepEqual(original, risk.PreparedCaptchaEvidence{}) {
				t.Fatal("foreign binding decrypted original custody")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*risk.CaptchaEvidenceRecord)
	}{
		{"intent", func(r *risk.CaptchaEvidenceRecord) { r.IntentDigest[0] ^= 1 }},
		{"proof", func(r *risk.CaptchaEvidenceRecord) { r.ProofDigest[0] ^= 1 }},
		{"evidence", func(r *risk.CaptchaEvidenceRecord) { r.EvidenceDigest[0] ^= 1 }},
		{"hostname", func(r *risk.CaptchaEvidenceRecord) { r.Hostname = "other.example" }},
		{"issued-at", func(r *risk.CaptchaEvidenceRecord) { r.IssuedAt = r.IssuedAt.Add(time.Microsecond) }},
		{"expires-at", func(r *risk.CaptchaEvidenceRecord) { r.ExpiresAt = r.ExpiresAt.Add(time.Microsecond) }},
		{"key-version", func(r *risk.CaptchaEvidenceRecord) { r.KeyVersion++ }},
	} {
		t.Run("record-"+tc.name, func(t *testing.T) {
			metadata := f.metadata
			tc.change(&metadata)
			record, original, err := f.cipher.openCaptchaWithOriginal(t.Context(), f.binding, metadata, f.encoded, f.issue.Prepared().Binding)
			if err == nil || record != (risk.CaptchaEvidenceRecord{}) || !reflect.DeepEqual(original, risk.PreparedCaptchaEvidence{}) {
				t.Fatal("foreign record metadata decrypted original custody")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*risk.CaptchaIntentBinding)
	}{
		{"command", func(i *risk.CaptchaIntentBinding) { i.CommandID = "AgICAgICAgICAgICAgICAg" }},
		{"digest", func(i *risk.CaptchaIntentBinding) { i.IntentDigest[0] ^= 1 }},
		{"policy", func(i *risk.CaptchaIntentBinding) { i.PolicyVersion++ }},
		{"key-version", func(i *risk.CaptchaIntentBinding) { i.KeyVersion++ }},
		{"flow", func(i *risk.CaptchaIntentBinding) { i.Replay.Flow.ChallengeID += "-other" }},
		{"provider", func(i *risk.CaptchaIntentBinding) { i.Replay.Provider = "hcaptcha" }},
		{"site", func(i *risk.CaptchaIntentBinding) { i.Replay.Site = "other" }},
		{"profile", func(i *risk.CaptchaIntentBinding) { i.Replay.APIProfile = "other" }},
		{"configuration", func(i *risk.CaptchaIntentBinding) { i.Replay.ConfigurationVersion = "other" }},
	} {
		t.Run("intent-"+tc.name, func(t *testing.T) {
			intent := f.issue.Prepared().Binding
			tc.change(&intent)
			record, original, err := f.cipher.openCaptchaWithOriginal(t.Context(), f.binding, f.metadata, f.encoded, intent)
			if err == nil || record != (risk.CaptchaEvidenceRecord{}) || !reflect.DeepEqual(original, risk.PreparedCaptchaEvidence{}) {
				t.Fatal("different original intent decrypted custody")
			}
		})
	}
}

func TestCaptchaOriginalCipherRejectsUnsignedTruncatedAndZeroCustody(t *testing.T) {
	f := newCaptchaOriginalCipherFixture(t, 1)
	tampered := bytes.Clone(f.encoded)
	tampered[len(tampered)-1] ^= 1
	for _, encoded := range [][]byte{nil, []byte(f.record.Reference.Reveal()), bytes.Repeat([]byte{0x41}, 100), f.encoded[:len(f.encoded)-1], tampered} {
		record, original, err := f.cipher.openCaptchaWithOriginal(t.Context(), f.binding, f.metadata, encoded, f.issue.Prepared().Binding)
		if err == nil || record != (risk.CaptchaEvidenceRecord{}) || !reflect.DeepEqual(original, risk.PreparedCaptchaEvidence{}) {
			t.Fatal("unsigned, truncated or tampered bytes returned custody")
		}
	}
	if encoded, err := f.cipher.sealCaptchaWithOriginal(t.Context(), f.binding, f.record, risk.CaptchaEvidenceIssue{}); err == nil || len(encoded) != 0 {
		t.Fatal("zero original acquired encrypted custody")
	}
	other, _, _ := captchaConfiguredFixture(t, captchaFlowFixture(), f.issue.Prepared().PreparedAt, 1)
	if encoded, err := f.cipher.sealCaptchaWithOriginal(t.Context(), f.binding, f.record, other); err == nil || len(encoded) != 0 {
		t.Fatal("different original nonce was paired with committed record")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	record, original, err := f.cipher.openCaptchaWithOriginal(ctx, f.binding, f.metadata, f.encoded, f.issue.Prepared().Binding)
	if err == nil || record != (risk.CaptchaEvidenceRecord{}) || !reflect.DeepEqual(original, risk.PreparedCaptchaEvidence{}) {
		t.Fatal("canceled decryption returned custody")
	}
}
