package reference

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
)

func FuzzAuditListCursor(f *testing.F) {
	key, binding := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 11, 12, 0, time.UTC)
	position := auditListCursorTestPosition(f, anchor.Add(-time.Hour), "audit-row", 9)
	valid, err := sealAuditListCursor(key, binding, anchor, anchor, position)
	if err != nil {
		f.Fatal(err)
	}
	for _, value := range []string{valid, position.after.String(), "", auditListCursorPrefix, strings.Repeat("a", 1025)} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		opened, originalAnchor, err := openAuditListCursor(key, binding, anchor, value)
		if err == nil {
			if opened != position || originalAnchor != anchor {
				t.Fatal("original opaque cursor lost its authenticated position")
			}
			return
		}
		if value == valid || !errors.Is(err, errInvalidAuditListCursor) || opened != (auditListPosition{}) || !originalAnchor.IsZero() {
			t.Fatal("modified or unsealed input returned a position")
		}
	})
}

func TestAuditListCursorRoundTripOpaqueAndFixedLength(t *testing.T) {
	key, binding := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 11, 12, 123456789, time.FixedZone("local", 7200))
	recordedAt := time.Date(2026, 12, 3, 10, 11, 12, 345678000, time.UTC)
	var tokenLength int
	for _, id := range []string{"a", strings.Repeat("q", 128), "row/" + strings.Repeat("z", 296)} {
		position := auditListCursorTestPosition(t, recordedAt, id, 9223372036854775807)
		position.snapshot[0] = byte(len(id))
		token, err := sealAuditListCursor(key, binding, anchor, anchor, position)
		if err != nil {
			t.Fatalf("seal: %v", err)
		}
		if len(token) == 0 || len(token) > 1024 {
			t.Fatalf("external token length = %d", len(token))
		}
		if !strings.HasPrefix(token, "alc2.") {
			t.Fatal("external cursor must use the persisted-snapshot protocol version")
		}
		if tokenLength != 0 && len(token) != tokenLength {
			t.Fatal("external length discloses native position length")
		}
		tokenLength = len(token)
		if strings.Contains(token, position.after.String()) || strings.Contains(token, "9223372036854775807") {
			t.Fatal("external token exposes native cursor or snapshot")
		}
		opened, originalAnchor, err := openAuditListCursor(key, binding, anchor.Add(time.Minute), token)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		if opened != position || opened.after.RecordID() != id || !opened.after.RecordedAt().Equal(position.after.RecordedAt()) {
			t.Fatal("native position changed")
		}
		if originalAnchor != anchor.UTC().Truncate(time.Microsecond) || originalAnchor.Location() != time.UTC {
			t.Fatalf("original UTC microsecond anchor changed: %v", originalAnchor)
		}
		otherToken, err := sealAuditListCursor(key, binding, anchor, anchor, position)
		if err != nil || otherToken == token {
			t.Fatal("sealing must use a fresh nonce")
		}
	}
}

func TestAuditListCursorBindingKeyAndGrammar(t *testing.T) {
	key, binding := auditListCursorTestKeys()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	position := auditListCursorTestPosition(t, now.Add(-time.Hour), "private-row-locator", 419)
	token, err := sealAuditListCursor(key, binding, now, now, position)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, wrongBinding := key, binding
	wrongKey[31] ^= 1
	wrongBinding[31] ^= 1
	for _, tc := range []struct {
		name    string
		key     [32]byte
		binding [32]byte
		token   string
	}{
		{"wrong key", wrongKey, binding, token},
		{"foreign scope", key, wrongBinding, token},
		{"zero key", [32]byte{}, binding, token},
		{"empty", key, binding, ""},
		{"oversized", key, binding, strings.Repeat("a", 1025)},
		{"native snapshot", key, binding, position.after.String()},
		{"native live", key, binding, auditListCursorTestLivePosition(t, now).String()},
		{"leading space", key, binding, " " + token},
		{"trailing space", key, binding, token + " "},
		{"newline", key, binding, token[:len(token)/2] + "\n" + token[len(token)/2:]},
		{"padding", key, binding, token + "="},
		{"truncated", key, binding, token[:len(token)-1]},
		{"tampered", key, binding, auditListCursorTestTamper(token)},
		{"raw frame", key, binding, base64.RawURLEncoding.EncodeToString([]byte(position.after.String()))},
		{"old external version", key, binding, "alc1." + strings.TrimPrefix(token, "alc2.")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, anchor, err := openAuditListCursor(tc.key, tc.binding, now, tc.token)
			if !errors.Is(err, errInvalidAuditListCursor) || err != errInvalidAuditListCursor || opened != (auditListPosition{}) || !anchor.IsZero() {
				t.Fatal("invalid external cursor must return only the sanitized sentinel and zero values")
			}
		})
	}
}

func TestAuditListCursorAbsoluteLifetimeAndPermissionClock(t *testing.T) {
	key, binding := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 0, 0, 123456000, time.UTC)
	position := auditListCursorTestPosition(t, anchor.Add(-time.Hour), "first", 24)
	token, err := sealAuditListCursor(key, binding, anchor, anchor, position)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		ok   bool
	}{
		{"at anchor", anchor, true},
		{"submicrosecond clock", anchor.Add(999 * time.Nanosecond), true},
		{"before expiration", anchor.Add(5*time.Minute - time.Microsecond), true},
		{"at expiration", anchor.Add(5 * time.Minute), false},
		{"after expiration", anchor.Add(5*time.Minute + time.Microsecond), false},
		{"backward clock", anchor.Add(-time.Microsecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, returnedAnchor, err := openAuditListCursor(key, binding, tc.now, token)
			if tc.ok {
				if err != nil || returnedAnchor != anchor {
					t.Fatalf("valid original clock anchor rejected: %v", err)
				}
			} else if err != errInvalidAuditListCursor || !returnedAnchor.IsZero() {
				t.Fatal("expired or future anchor accepted")
			}
		})
	}
	_, carried, err := openAuditListCursor(key, binding, anchor.Add(4*time.Minute), token)
	if err != nil {
		t.Fatal(err)
	}
	next := auditListCursorTestPosition(t, position.after.RecordedAt(), "second", position.after.Snapshot())
	next.snapshot = position.snapshot
	nextToken, err := sealAuditListCursor(key, binding, anchor.Add(4*time.Minute), carried, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := openAuditListCursor(key, binding, anchor.Add(5*time.Minute), nextToken); err != errInvalidAuditListCursor {
		t.Fatal("subsequent page renewed original lifetime")
	}
}

func TestAuditListCursorRejectsUnrepresentablePositionsAndAnchors(t *testing.T) {
	key, binding := auditListCursorTestKeys()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	valid := auditListCursorTestPosition(t, now, "row", 1)
	oversized := auditListCursorTestPosition(t, now, strings.Repeat("x", 1024), 1)
	for _, tc := range []struct {
		name     string
		key      [32]byte
		anchor   time.Time
		position auditListPosition
	}{
		{"empty position", key, now, auditListPosition{}},
		{"missing native position", key, now, auditListPosition{snapshot: valid.snapshot}},
		{"live position", key, now, auditListPosition{after: auditListCursorTestLivePosition(t, now), snapshot: valid.snapshot}},
		{"zero persisted snapshot", key, now, auditListPosition{after: valid.after}},
		{"oversized position", key, now, oversized},
		{"zero key", [32]byte{}, now, valid},
		{"zero anchor", key, time.Time{}, valid},
		{"future anchor", key, now.Add(time.Microsecond), valid},
		{"expired anchor", key, now.Add(-5 * time.Minute), valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := sealAuditListCursor(tc.key, binding, now, tc.anchor, tc.position)
			if token != "" || err != errInvalidAuditListCursor {
				t.Fatal("unrepresentable cursor must fail closed with sanitized sentinel")
			}
		})
	}
}

func auditListCursorTestKeys() ([32]byte, [32]byte) {
	var key, binding [32]byte
	for i := range key {
		key[i], binding[i] = byte(i+1), byte(i+65)
	}
	return key, binding
}

func auditListCursorTestPosition(t testing.TB, recordedAt time.Time, id string, snapshot uint64) auditListPosition {
	t.Helper()
	position, err := audit.NewSnapshotCursor(recordedAt, id, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return auditListPosition{after: position, snapshot: [16]byte{1, 23, 45, 67, 89, 101, 123, 145, 167, 189, 201, 223, 245, 6, 8, 10}}
}

func TestAuditListCursorOpensIndependentPersistedSnapshotFrame(t *testing.T) {
	key, binding := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	position := auditListCursorTestPosition(t, anchor.Add(-time.Hour), "row", 24)
	position.snapshot = [16]byte{255, 0, 253, 0, 251, 0, 249, 0, 247, 0, 245, 0, 243, 0, 241, 239}
	token := auditListCursorTestSnapshotFrame(t, key, binding, anchor, position)
	opened, returnedAnchor, err := openAuditListCursor(key, binding, anchor, token)
	if err != nil || opened != position || returnedAnchor != anchor {
		t.Fatal("independent v2 frame lost persisted snapshot, native position, or original anchor")
	}

	position.snapshot = [16]byte{}
	token = auditListCursorTestSnapshotFrame(t, key, binding, anchor, position)
	opened, returnedAnchor, err = openAuditListCursor(key, binding, anchor, token)
	if err != errInvalidAuditListCursor || opened != (auditListPosition{}) || !returnedAnchor.IsZero() {
		t.Fatal("authenticated frame without persisted snapshot must fail closed")
	}
}

// Construct the specified wire layout independently of the encoder, so the
// decoder's zero-handle rejection is not hidden behind the encoder's guard.
func auditListCursorTestSnapshotFrame(t *testing.T, key, binding [32]byte, anchor time.Time, position auditListPosition) string {
	t.Helper()
	derived := hmac.New(sha256.New, key[:])
	_, _ = derived.Write([]byte("go-identity/reference/audit-list-cursor/aes256gcm/v2"))
	block, err := aes.NewCipher(derived.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 27+512)
	frame[0] = 2
	binary.BigEndian.PutUint64(frame[1:9], uint64(anchor.UnixMicro()))
	copy(frame[9:25], position.snapshot[:])
	native := position.after.String()
	binary.BigEndian.PutUint16(frame[25:27], uint16(len(native)))
	copy(frame[27:], native)
	// This deterministic nonce is confined to synthetic test fixtures.
	nonce := make([]byte, aead.NonceSize())
	sealed := aead.Seal(nonce, nonce, frame, binding[:])
	return "alc2." + base64.RawURLEncoding.EncodeToString(sealed)
}

func auditListCursorTestLivePosition(t *testing.T, recordedAt time.Time) audit.Cursor {
	t.Helper()
	position, err := audit.NewCursor(recordedAt, "live")
	if err != nil {
		t.Fatal(err)
	}
	return position
}

func auditListCursorTestTamper(token string) string {
	value := []byte(token)
	i := len(value) / 2
	if value[i] == 'A' {
		value[i] = 'B'
	} else {
		value[i] = 'A'
	}
	return string(value)
}
