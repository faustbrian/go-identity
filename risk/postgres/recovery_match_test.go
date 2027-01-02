package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
)

func recoveryMatchBinding() identity.CommandBinding {
	return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "AwMDAwMDAwMDAwMDAwMDAw", OperationID: "identity.risk.lockout.start", RecordID: "record", SchemaID: "schema", SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 3}
}

func TestRecoveryCommandIDAcceptsOnlySixteenRawBytes(t *testing.T) {
	raw, ok := recoveryCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	if !ok || !bytes.Equal(raw, bytes.Repeat([]byte{1}, 16)) {
		t.Fatal("a valid command ID was refused", raw, ok)
	}
	for _, id := range []identity.CommandID{"", "AQEBAQEBAQEBAQEBAQEB", "AQEBAQEBAQEBAQEBAQEBAQEB", "AQEBAQEBAQEBAQEBAQEBA!", "AQEBAQEBAQEBAQEBAQEBAQ=="} {
		if raw, ok := recoveryCommandID(id); ok || raw != nil {
			t.Fatal("a malformed command ID was decoded", id)
		}
	}
}

func TestBindingDigestMatchesRefusesEveryOtherDigest(t *testing.T) {
	b := recoveryMatchBinding()
	digest := bindingDigest(b)
	if !bindingDigestMatches(b, digest[:]) {
		t.Fatal("the original digest was refused")
	}
	flipped := digest
	flipped[31] ^= 1
	other := b
	other.PolicyVersion++
	otherDigest := bindingDigest(other)
	for name, stored := range map[string][]byte{"empty": nil, "short": digest[:31], "long": append(digest[:], 0), "flipped": flipped[:], "other binding": otherDigest[:]} {
		if bindingDigestMatches(b, stored) {
			t.Fatal("a foreign digest matched", name)
		}
	}
}

func TestLockoutTransitionMatchesRefusesEveryForeignRow(t *testing.T) {
	b := recoveryMatchBinding()
	l := identitypostgres.LifecyclePlan{BeforeVersion: 5, AfterVersion: 6}
	digest := bindingDigest(b)
	if !lockoutTransitionMatches(b, l, "record", b.OperationID, "5", "6", digest[:]) {
		t.Fatal("the original transition was refused")
	}
	for name, matches := range map[string]bool{
		"other record":    lockoutTransitionMatches(b, l, "other", b.OperationID, "5", "6", digest[:]),
		"other operation": lockoutTransitionMatches(b, l, "record", "identity.risk.lockout.end", "5", "6", digest[:]),
		"other before":    lockoutTransitionMatches(b, l, "record", b.OperationID, "4", "6", digest[:]),
		"other after":     lockoutTransitionMatches(b, l, "record", b.OperationID, "5", "7", digest[:]),
		"other digest":    lockoutTransitionMatches(b, l, "record", b.OperationID, "5", "6", digest[:31]),
	} {
		if matches {
			t.Fatal("a foreign lockout transition matched", name)
		}
	}
}

func TestIssuedEvidenceMatchesRefusesEveryForeignRow(t *testing.T) {
	b := recoveryMatchBinding()
	digest := bindingDigest(b)
	if !issuedEvidenceMatches(b, "record", "user", b.OperationID, digest[:]) {
		t.Fatal("the original evidence was refused")
	}
	for name, matches := range map[string]bool{
		"other record":  issuedEvidenceMatches(b, "other", "user", b.OperationID, digest[:]),
		"other user":    issuedEvidenceMatches(b, "record", "other", b.OperationID, digest[:]),
		"other purpose": issuedEvidenceMatches(b, "record", "user", "other", digest[:]),
		"other digest":  issuedEvidenceMatches(b, "record", "user", b.OperationID, nil),
	} {
		if matches {
			t.Fatal("foreign issued evidence matched", name)
		}
	}
}
