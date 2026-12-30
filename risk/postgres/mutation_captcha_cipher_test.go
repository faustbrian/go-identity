package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// The captcha record AAD refuses each invalid binding or record field
// alone, accepts the lifetime ceiling and a 253-byte hostname, and
// refuses a 254-byte or invalid UTF-8 hostname.
func TestCaptchaRecordAADRefusesEachInvalidField(t *testing.T) {
	f := newCaptchaOriginalCipherFixture(t, 1)
	if _, err := captchaRecordAAD(f.binding, f.record); err != nil {
		t.Fatal("the issued record has no AAD", err)
	}
	for name, change := range map[string]func(*risk.CaptchaEvidenceRecord){
		"the lifetime ceiling": func(r *risk.CaptchaEvidenceRecord) { r.ExpiresAt = r.IssuedAt.Add(evidenceRecordCeiling) },
		"a 253-byte hostname":  func(r *risk.CaptchaEvidenceRecord) { r.Hostname = strings.Repeat("h", 253) },
	} {
		accepted := f.record
		change(&accepted)
		if _, err := captchaRecordAAD(f.binding, accepted); err != nil {
			t.Fatal("the captcha record AAD refused", name, err)
		}
	}
	otherRecord := f.binding
	otherRecord.RecordID = "other"
	if _, err := captchaRecordAAD(otherRecord, f.record); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("a record id other than the command id was accepted", err)
	}
	if _, err := captchaRecordAAD(identity.CommandBinding{}, f.record); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("an invalid binding was accepted", err)
	}
	for name, change := range map[string]func(*risk.CaptchaEvidenceRecord){
		"key version 0":         func(r *risk.CaptchaEvidenceRecord) { r.KeyVersion = 0 },
		"a zero intent digest":  func(r *risk.CaptchaEvidenceRecord) { r.IntentDigest = [32]byte{} },
		"a zero proof digest":   func(r *risk.CaptchaEvidenceRecord) { r.ProofDigest = [32]byte{} },
		"a zero lookup digest":  func(r *risk.CaptchaEvidenceRecord) { r.EvidenceDigest = [32]byte{} },
		"a non-UTC issuance":    func(r *risk.CaptchaEvidenceRecord) { r.IssuedAt = r.IssuedAt.In(time.FixedZone("x", 0)) },
		"a non-UTC expiry":      func(r *risk.CaptchaEvidenceRecord) { r.ExpiresAt = r.ExpiresAt.In(time.FixedZone("x", 0)) },
		"an expiry at issuance": func(r *risk.CaptchaEvidenceRecord) { r.ExpiresAt = r.IssuedAt },
		"a lifetime over limit": func(r *risk.CaptchaEvidenceRecord) {
			r.ExpiresAt = r.IssuedAt.Add(evidenceRecordCeiling + time.Microsecond)
		},
		"a 254-byte hostname": func(r *risk.CaptchaEvidenceRecord) { r.Hostname = strings.Repeat("h", 254) },
		"an invalid hostname": func(r *risk.CaptchaEvidenceRecord) { r.Hostname = "\xff" },
	} {
		changed := f.record
		change(&changed)
		if _, err := captchaRecordAAD(f.binding, changed); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("the captcha record AAD accepted", name, err)
		}
	}
}

// Sealing with the original refuses a row whose binding differs from the
// original's signed intent, even when the record itself still matches.
func TestCaptchaSealWithOriginalRefusesAnotherBinding(t *testing.T) {
	f := newCaptchaOriginalCipherFixture(t, 1)
	other := f.binding
	other.PolicyVersion++
	if _, err := captchaRecordAAD(other, f.record); err != nil {
		t.Fatal("the other binding is not otherwise sealable", err)
	}
	if encoded, err := f.cipher.sealCaptchaWithOriginal(t.Context(), other, f.record, f.issue); !errors.Is(err, risk.ErrInvalidEvidenceExecution) || len(encoded) != 0 {
		t.Fatal("another binding sealed the original", err)
	}
}
