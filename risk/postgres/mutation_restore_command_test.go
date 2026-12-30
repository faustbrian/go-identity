package postgres

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// An issue command restores under up to 16 configured keys and refuses 17
// or none; a key version of 2^32-1 is still representable and restores.
func TestRestoreCommandKeyBounds(t *testing.T) {
	issue, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	cmd, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	for n, ok := range map[int]bool{0: false, 1: true, 16: true, 17: false} {
		if _, err := restoreCommand(cmd, slices.Repeat([]risk.EvidenceKey{key}, n), 3); ok != (err == nil) {
			t.Fatal("restoring under keys", n, err)
		}
	}

	last, err := risk.NewEvidenceKey(^uint32(0), bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var lastIssue risk.EvidenceIssue
	issuer, request, _ := issuanceFixture(t, risk.PhoneResetInitiation, time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC), "AQEBAQEBAQEBAQEBAQEBAQ", captureExecutor{&lastIssue}, false, []risk.EvidenceKey{last})
	if _, err := issuer.Evaluate(context.Background(), request); err != nil || lastIssue.Prepared().Binding.KeyVersion != ^uint32(0) {
		t.Fatal("the last key version issued nothing", err)
	}
	lastCmd, err := MapIssue(lastIssue, issueBinding(lastIssue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreCommand(lastCmd, []risk.EvidenceKey{last}, 3); err != nil {
		t.Fatal("key version 2^32-1 was refused", err)
	}
	if _, err := restoreCommand(lastCmd, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("another key restored the command", err)
	}
}

// A command bound to another policy version is refused even though its
// signed fields still carry the expected one.
func TestRestoreCommandRefusesAnotherBindingPolicy(t *testing.T) {
	issue, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	cmd, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := cmd.Feature()
	s.Binding.PolicyVersion++
	other, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreCommand(other, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("another binding policy version restored", err)
	}
}

// A command for another operation is refused even when it carries the
// issue's exact signed fields.
func TestRestoreCommandRefusesAnotherOperation(t *testing.T) {
	issue, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	cmd, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := cmd.Feature()
	s.Operation.SchemaID = "identity-risk-evidence-other-v1"
	s.Binding.SchemaID = s.Operation.SchemaID
	other, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreCommand(other, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("another operation restored", err)
	}
}

// An issue signed under another policy version is refused under this
// policy even when its command binding claims this one.
func TestRestoreCommandRefusesAnotherSignedPolicy(t *testing.T) {
	var issue risk.EvidenceIssue
	issuer, request, key := issuanceFixtureAtPolicy(t, 4, risk.PhoneResetInitiation, time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC), "AQEBAQEBAQEBAQEBAQEBAQ", captureExecutor{&issue}, false, nil, nil)
	if _, err := issuer.Evaluate(context.Background(), request); err != nil || issue.Prepared().Binding.PolicyVersion != 4 {
		t.Fatal("the fixture issued nothing under policy 4", err)
	}
	cmd, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreCommand(cmd, []risk.EvidenceKey{key}, 4); err != nil {
		t.Fatal("the policy-4 command was refused under policy 4", err)
	}
	s, _ := cmd.Feature()
	s.Binding.PolicyVersion = 3
	claimed, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreCommand(claimed, []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("a policy-4 issue restored under a policy-3 binding", err)
	}
}

// A 32-byte evidence value with one more byte is refused even though its
// first 32 bytes are the signed ones.
func TestRestoreCommandRefusesLongDigests(t *testing.T) {
	issue, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	cmd, err := MapIssue(issue, issueBinding(issue.Prepared()))
	if err != nil {
		t.Fatal(err)
	}
	long := func(v *identity.FeatureValue) { v.Bytes = append(v.Bytes, 0) }
	for _, name := range []string{"evidence.intent", "evidence.proof", "evidence.nonce", "evidence.signature"} {
		if _, err := restoreCommand(withField(t, cmd, name, long), []risk.EvidenceKey{key}, 3); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
			t.Fatal("a 33-byte value restored", name, err)
		}
	}
}
