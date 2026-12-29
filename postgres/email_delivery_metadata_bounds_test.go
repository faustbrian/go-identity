package postgres

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

// Production reads only the exported bounds; the page fits one Work.Query
// result, and the attempt bound binds before the per-intent cap would.
func TestEmailDeliveryMetadataLimitsFollowConstants(t *testing.T) {
	l := emailDeliveryMetadataLimits
	if l.page != emailDeliveryMetadataPage || l.intents != MaximumEmailDeliveryMetadataIntents || l.attempts != MaximumEmailDeliveryMetadataAttempts {
		t.Fatal("enforced limits drifted from the exported constants", l)
	}
	// One page plus the overflow sentinel stays within Query's 256-row cap.
	// One attempts batch, ten attempts plus one sentinel per intent, fits too.
	if MaximumEmailDeliveryMetadataAttemptBatch < 1 || MaximumEmailDeliveryMetadataAttemptBatch*11 > 256 {
		t.Fatal("the attempts batch no longer fits one Work.Query result")
	}
	if l.page < 1 || l.page+1 > 256 || l.intents < l.page || l.attempts > 10*l.intents {
		t.Fatal("bounds no longer fit the Work read budget", l)
	}
}

// At the real exported bound, computed in memory: the maximum is accepted and
// one more intent or attempt is refused, so the fragment stages nothing.
func TestEmailDeliveryMetadataPositionRefusesAboveRealMaximum(t *testing.T) {
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	build := func(intents, attempts int) EmailDeliveryMetadata {
		m := EmailDeliveryMetadata{TenantID: "tenant", SubjectID: "user"}
		left := attempts
		for i := range intents {
			intent := EmailDeliveryIntentMetadata{IntentID: fmt.Sprintf("%064x", i+1), CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", Purpose: "identity.email.verification-request", LocalState: "planned", StatusVersion: 1, CreatedAt: at, ExpiresAt: at.Add(time.Minute)}
			for j := 0; j < 10 && left > 0; j++ {
				intent.Attempts = append(intent.Attempts, EmailDeliveryAttemptMetadata{Generation: uint32(j + 1), Number: 1, StartedAt: at, Outcome: "in-progress"})
				left--
			}
			m.Intents = append(m.Intents, intent)
		}
		return m
	}
	if _, err := emailDeliveryMetadataPosition("tenant", "user", build(MaximumEmailDeliveryMetadataIntents, MaximumEmailDeliveryMetadataAttempts)); err != nil {
		t.Fatal("the exported maximum was refused", err)
	}
	if v, err := emailDeliveryMetadataPosition("tenant", "user", build(MaximumEmailDeliveryMetadataIntents+1, 0)); err == nil || v != 0 {
		t.Fatal("one intent above the maximum was accepted")
	}
	if v, err := emailDeliveryMetadataPosition("tenant", "user", build(MaximumEmailDeliveryMetadataIntents, MaximumEmailDeliveryMetadataAttempts+1)); err == nil || v != 0 {
		t.Fatal("one attempt above the maximum was accepted")
	}
}

func TestPrivacyFragmentChunksSplitAtTheBoundary(t *testing.T) {
	for _, n := range []int{0, 1, 3, 4, 5, 8, 9} {
		wire := bytes.Repeat([]byte{'x'}, n)
		for i := range wire {
			wire[i] = byte(i)
		}
		chunks := privacyFragmentChunks(wire, 4)
		if want := (n + 3) / 4; len(chunks) != want {
			t.Fatal(n, "chunks", len(chunks), "want", want)
		}
		var joined []byte
		for i, c := range chunks {
			if len(c) == 0 || len(c) > 4 || i < len(chunks)-1 && len(c) != 4 || cap(c) != len(c) {
				t.Fatal(n, "chunk", i, "has bad bounds", len(c), cap(c))
			}
			joined = append(joined, c...)
		}
		if sha256.Sum256(joined) != sha256.Sum256(wire) {
			t.Fatal(n, "chunked digest differs from a single stage")
		}
	}
	// A wire within one chunk stages exactly as one Stage call did.
	wire := bytes.Repeat([]byte{'y'}, privacyFragmentChunkBytes)
	if chunks := privacyFragmentChunks(wire, privacyFragmentChunkBytes); len(chunks) != 1 || !bytes.Equal(chunks[0], wire) {
		t.Fatal("a one-chunk wire changed shape")
	}
	if chunks := privacyFragmentChunks(append(wire, 'z'), privacyFragmentChunkBytes); len(chunks) != 2 || len(chunks[1]) != 1 {
		t.Fatal("one byte above a chunk did not split")
	}
}

// A generic enqueue intent carries any caller-defined purpose; the command
// purpose it names must be one the closed table exports.
func TestEmailDeliveryMetadataPositionChecksCommandPurpose(t *testing.T) {
	for _, c := range []struct {
		purpose, command string
		ok               bool
	}{
		{"custom.security-notice", "identity.delivery.enqueue", true},
		{"identity.email.verification-request", "identity.email.verification-send", true},
		{"identity.email.verification-request", "", true},
		{"custom.security-notice", "", false},
		{"custom.security-notice", "identity.password.reset-request", false},
		{"identity.email.change-notification", "identity.email.verification-send", false},
		{"", "identity.delivery.enqueue", false},
	} {
		m := emailDeliveryProjectionFixture()
		m.Intents[0].Purpose, m.Intents[0].CommandPurpose = c.purpose, c.command
		if _, err := emailDeliveryMetadataPosition("tenant", "user", m); (err == nil) != c.ok {
			t.Fatal(c.purpose, c.command, "accepted:", err == nil, "want", c.ok)
		}
	}
}
