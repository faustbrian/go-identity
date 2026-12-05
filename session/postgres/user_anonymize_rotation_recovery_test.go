package postgres

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestDisposedRotationRecoveryRequiresExactBindingAndRetiredCustody(t *testing.T) {
	row, binding, lifecycle, original, intent := disposedRotationRecoveryFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*retainedRotationRow)
	}{
		{"exact historical evidence", nil},
		{"source present", func(n *retainedRotationRow) { n.sourceBytes = []byte(`{}`) }},
		{"successor present", func(n *retainedRotationRow) { n.successorBytes = []byte(`{}`) }},
		{"JSON null source", func(n *retainedRotationRow) { n.sourceBytes = []byte(`null`) }},
		{"wrong operation", func(n *retainedRotationRow) { n.purpose = "identity.session.update" }},
		{"wrong subject", func(n *retainedRotationRow) { n.user = "another-subject" }},
		{"wrong session", func(n *retainedRotationRow) { n.id = "another-session" }},
		{"invalid family", func(n *retainedRotationRow) { n.family = "" }},
		{"wrong before version", func(n *retainedRotationRow) { n.before = "9" }},
		{"wrong after version", func(n *retainedRotationRow) { n.after = "10" }},
		{"scaled version", func(n *retainedRotationRow) { n.before += ".0" }},
		{"wrong binding", func(n *retainedRotationRow) { n.binding = make([]byte, 32) }},
		{"short source hash", func(n *retainedRotationRow) { n.sourceHash = n.sourceHash[:31] }},
		{"zero successor hash", func(n *retainedRotationRow) { n.successorHash = make([]byte, 32) }},
		{"missing intent", func(n *retainedRotationRow) { n.intent = nil }},
		{"zero intent", func(n *retainedRotationRow) { n.intent = make([]byte, 32) }},
		{"zero lookup version", func(n *retainedRotationRow) { n.version = 0 }},
		{"overflow lookup version", func(n *retainedRotationRow) { n.version = 1 << 32 }},
		{"zero predecessor digest", func(n *retainedRotationRow) { n.digest = make([]byte, 32) }},
		{"unretired claim", func(n *retainedRotationRow) { n.retired = false }},
		{"wrong retired user", func(n *retainedRotationRow) { n.retiredUser = "another-subject" }},
		{"wrong retired session", func(n *retainedRotationRow) { n.retiredID = "another-session" }},
		{"wrong retired family", func(n *retainedRotationRow) { n.retiredFamily = "another-family" }},
		{"wrong retired before", func(n *retainedRotationRow) { n.retiredBefore = "9" }},
		{"invalid expiry", func(n *retainedRotationRow) { n.expiry = "infinity" }},
		{"noncanonical expiry", func(n *retainedRotationRow) { n.expiry = "2026-12-06T00:00:00+00:00" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := row
			if tc.change != nil {
				tc.change(&candidate)
			}
			got, err := candidate.disposedEvidence(binding, lifecycle)
			if tc.change != nil {
				if !errors.Is(err, session.ErrUnavailable) || got != (retainedRotation{}) {
					t.Fatal("mismatched disposition produced recoverable evidence", err)
				}
				return
			}
			before, _ := original.Source.Bindings()
			life, _ := original.Source.Lifetime(before.LastActivityAt)
			if err != nil || !got.disposed || got.family != before.FamilyID || got.lookup != before.Lookup ||
				!got.expires.Equal(life.AbsoluteExpiresAt) || got.intent != intent || got.familyVersion != 0 ||
				got.source != (session.Session{}) || got.successor != (session.Session{}) {
				t.Fatal("disposed scalar evidence manufactured payload or frozen marker authority", err)
			}
		})
	}
	for _, transition := range []kernel.LifecyclePlan{{}, {BeforeVersion: 1, AfterVersion: 3}, {BeforeVersion: ^uint64(0)}} {
		if got, err := row.disposedEvidence(binding, transition); err == nil || got != (retainedRotation{}) {
			t.Fatal("invalid lifecycle produced disposed evidence", err)
		}
	}
}

func TestDisposedRotationRecoveryRechecksOriginalHashesAuthorityAndLifetime(t *testing.T) {
	row, binding, lifecycle, original, intent := disposedRotationRecoveryFixture(t)
	retained, err := row.disposedEvidence(binding, lifecycle)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := original.Source.Bindings()
	vector, _ := before.Authority.Bindings()
	retained.familyVersion = vector.SessionFamily.Version
	if !retained.matchesDisposedOriginal(original, intent) {
		t.Fatal("exact original request no longer recovers its historical receipt")
	}
	for _, tc := range []struct {
		name   string
		change func(*retainedRotation)
	}{
		{"missing marker version", func(n *retainedRotation) { n.familyVersion = 0 }},
		{"newer family version", func(n *retainedRotation) { n.familyVersion++ }},
		{"saturated family version", func(n *retainedRotation) { n.familyVersion = ^uint64(0) }},
		{"wrong family", func(n *retainedRotation) { n.family = "another-family" }},
		{"different original source", func(n *retainedRotation) { n.sourceHash[0] ^= 1 }},
		{"different original successor", func(n *retainedRotation) { n.successorHash[0] ^= 1 }},
		{"changed original intent", func(n *retainedRotation) { n.intent[0] ^= 1 }},
		{"different predecessor key", func(n *retainedRotation) { n.lookup.KeyVersion++ }},
		{"different predecessor digest", func(n *retainedRotation) { n.lookup.Sum[0] ^= 1 }},
		{"different absolute expiry", func(n *retainedRotation) { n.expires = n.expires.Add(time.Second) }},
		{"not disposed", func(n *retainedRotation) { n.disposed = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := retained
			tc.change(&candidate)
			if candidate.matchesDisposedOriginal(original, intent) {
				t.Fatal("different original request or retired custody accepted")
			}
		})
	}
}

func TestDisposedRotationRecoveryDoesNotRelaxIntactParticipantEvidence(t *testing.T) {
	row, binding, lifecycle, original, _ := disposedRotationRecoveryFixture(t)
	if got, err := row.intactEvidence(binding, lifecycle); err == nil || got != (retainedRotation{}) {
		t.Fatal("disposed rotation became ordinary participant evidence", err)
	}
	row.sourceBytes, _, _ = encodeRecord(original.Source)
	row.successorBytes, _, _ = encodeRecord(original.Successor)
	got, err := row.intactEvidence(binding, lifecycle)
	gotSource, _, sourceErr := encodeRecord(got.source)
	gotSuccessor, _, successorErr := encodeRecord(got.successor)
	if err != nil || sourceErr != nil || successorErr != nil || !bytes.Equal(gotSource, row.sourceBytes) || !bytes.Equal(gotSuccessor, row.successorBytes) || got.disposed {
		t.Fatal("intact rotation lost original historical Session behavior", err)
	}
	row.successorBytes = nil
	if got, err := row.intactEvidence(binding, lifecycle); err == nil || got != (retainedRotation{}) {
		t.Fatal("half-disposed rotation became intact participant evidence", err)
	}
}

func disposedRotationRecoveryFixture(t *testing.T) (retainedRotationRow, identity.CommandBinding, kernel.LifecyclePlan, session.RotationCommandSpec, [32]byte) {
	t.Helper()
	request := rotationMappingFixture(t)
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	native, _, _, err := nativeRotationIntent(mapped)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := native.Rotation()
	before, _ := original.Source.Bindings()
	after, _ := original.Successor.Bindings()
	lifecycle := kernel.LifecyclePlan{BeforeVersion: before.Version, AfterVersion: after.Version}
	_, binding := rotationEvidence(original.Binding, lifecycle)
	source, _, _ := encodeRecord(original.Source)
	successor, _, _ := encodeRecord(original.Successor)
	sourceHash, successorHash := sha256.Sum256(source), sha256.Sum256(successor)
	intent, err := rotationIntentDigest(mapped)
	if err != nil {
		t.Fatal(err)
	}
	life, err := original.Source.Lifetime(before.LastActivityAt)
	if err != nil {
		t.Fatal(err)
	}
	row := retainedRotationRow{purpose: original.Binding.OperationID, user: string(before.UserID), id: before.SessionID, family: before.FamilyID,
		before: strconv.FormatUint(before.Version, 10), after: strconv.FormatUint(after.Version, 10), binding: binding[:],
		sourceHash: sourceHash[:], successorHash: successorHash[:], intent: intent[:], version: int64(before.Lookup.KeyVersion), digest: before.Lookup.Sum[:],
		retiredUser: string(before.UserID), retiredID: before.SessionID, retiredFamily: before.FamilyID,
		retiredBefore: strconv.FormatUint(before.Version, 10), expiry: life.AbsoluteExpiresAt.UTC().Format(storedTimeLayout), retired: true}
	return row, original.Binding, lifecycle, original, intent
}
