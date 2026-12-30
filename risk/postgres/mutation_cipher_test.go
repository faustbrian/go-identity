package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// sealedRecord returns a cipher, an issued record, its binding and the
// record sealed under them.
func sealedRecord(t *testing.T) (recordCipher, identity.CommandBinding, risk.EvidenceRecord, []byte) {
	t.Helper()
	issue, _ := evaluatedIssue(t, risk.PhoneResetInitiation)
	r, err := issue.Materialize(issue.Prepared().PreparedAt.Add(time.Microsecond))
	if err != nil {
		t.Fatal(err)
	}
	c, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := c.Feature()
	cipher, err := newRecordCipher(map[string][]byte{"wrap-v1": bytes.Repeat([]byte{0x71}, 32)}, "wrap-v1")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := cipher.seal(context.Background(), s.Binding, r)
	if err != nil {
		t.Fatal(err)
	}
	return cipher, s.Binding, r, encoded
}

// Sealing refuses a missing context, a cipher without a service and a
// record without a reference as invalid execution, each alone.
func TestRecordSealRefusesEachMissingInput(t *testing.T) {
	cipher, b, r, _ := sealedRecord(t)
	var missing context.Context
	metadata := r
	metadata.Reference = risk.RiskEvidenceRef{}
	for name, seal := range map[string]func() error{
		"a missing context":   func() error { _, err := cipher.seal(missing, b, r); return err },
		"a missing service":   func() error { _, err := recordCipher{}.seal(context.Background(), b, r); return err },
		"a missing reference": func() error { _, err := cipher.seal(context.Background(), b, metadata); return err },
	} {
		if err := seal(); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("sealing accepted", name, err)
		}
	}
}

// Opening refuses a missing context, a cipher without a service, a record
// that already carries its reference and an envelope over 1024 bytes as
// invalid execution, each alone; a 1024-byte envelope is parsed, so it
// fails as unavailable evidence instead.
func TestRecordOpenRefusesEachInvalidInput(t *testing.T) {
	cipher, b, r, encoded := sealedRecord(t)
	var missing context.Context
	metadata := r
	metadata.Reference = risk.RiskEvidenceRef{}
	for name, open := range map[string]func() error{
		"a missing context":    func() error { _, err := cipher.open(missing, b, metadata, encoded); return err },
		"a missing service":    func() error { _, err := recordCipher{}.open(context.Background(), b, metadata, encoded); return err },
		"a present reference":  func() error { _, err := cipher.open(context.Background(), b, r, encoded); return err },
		"a 1025-byte envelope": func() error { _, err := cipher.open(context.Background(), b, metadata, make([]byte, 1025)); return err },
	} {
		if err := open(); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("opening accepted", name, err)
		}
	}
	if _, err := cipher.open(context.Background(), b, metadata, make([]byte, 1024)); !errors.Is(err, risk.ErrEvidenceUnavailable) {
		t.Fatal("a 1024-byte envelope was not parsed", err)
	}
}

// The record AAD refuses each invalid record field alone: key version 0,
// each zero digest, an unrepresentable time, an expiry not after issuance,
// and a lifetime over the ceiling; the ceiling itself is accepted.
func TestRecordAADRefusesEachInvalidField(t *testing.T) {
	_, b, r, _ := sealedRecord(t)
	if _, err := recordAAD(b, r); err != nil {
		t.Fatal("the issued record has no AAD", err)
	}
	ceiling := r
	ceiling.ExpiresAt = ceiling.IssuedAt.Add(evidenceRecordCeiling)
	if _, err := recordAAD(b, ceiling); err != nil {
		t.Fatal("a lifetime at the ceiling was refused", err)
	}
	for name, change := range map[string]func(*risk.EvidenceRecord){
		"key version 0":         func(r *risk.EvidenceRecord) { r.KeyVersion = 0 },
		"a zero intent digest":  func(r *risk.EvidenceRecord) { r.IntentDigest = [32]byte{} },
		"a zero proof digest":   func(r *risk.EvidenceRecord) { r.ProofDigest = [32]byte{} },
		"a zero lookup digest":  func(r *risk.EvidenceRecord) { r.EvidenceDigest = [32]byte{} },
		"a non-UTC issuance":    func(r *risk.EvidenceRecord) { r.IssuedAt = r.IssuedAt.In(time.FixedZone("x", 0)) },
		"a non-UTC expiry":      func(r *risk.EvidenceRecord) { r.ExpiresAt = r.ExpiresAt.In(time.FixedZone("x", 0)) },
		"an expiry at issuance": func(r *risk.EvidenceRecord) { r.ExpiresAt = r.IssuedAt },
		"a lifetime over limit": func(r *risk.EvidenceRecord) { r.ExpiresAt = r.IssuedAt.Add(evidenceRecordCeiling + time.Microsecond) },
	} {
		changed := r
		change(&changed)
		if _, err := recordAAD(b, changed); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("the record AAD accepted", name, err)
		}
	}
}
