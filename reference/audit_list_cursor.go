package reference

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	audit "github.com/faustbrian/go-audit"
)

var errInvalidAuditListCursor = errors.New("reference: invalid audit list cursor")

const (
	auditListCursorPrefix    = "alc2."
	auditListCursorKeyDomain = "go-identity/reference/audit-list-cursor/aes256gcm/v2"
	auditListCursorLifetime  = 5 * time.Minute

	// A fixed encrypted envelope hides both the native locator and its length.
	// Larger valid native rows fail closed rather than truncating their position.
	auditListCursorPositionBytes = 512
	auditListCursorHeaderBytes   = 27 // version, original UTC microsecond anchor, snapshot handle, position length
	auditListCursorFrameBytes    = auditListCursorHeaderBytes + auditListCursorPositionBytes
)

// auditListPosition binds a native adapter position to its persisted MVCC
// snapshot. Neither component is valid for Reference pagination on its own.
type auditListPosition struct {
	after    audit.Cursor
	snapshot [16]byte
}

// sealAuditListCursor carries the original permission clock anchor, not the
// current page's clock. The caller supplies a hash of the complete authorized
// query/session/policy scope, shared by every transport for the same operation.
func sealAuditListCursor(key, binding [32]byte, now, anchor time.Time, position auditListPosition) (string, error) {
	now = now.UTC().Truncate(time.Microsecond)
	anchor = anchor.UTC().Truncate(time.Microsecond)
	if !validAuditListCursorAnchor(now, anchor) || position.snapshot == ([16]byte{}) || position.after.IsZero() || position.after.Snapshot() == 0 {
		return "", errInvalidAuditListCursor
	}
	native := position.after.String()
	if len(native) == 0 || len(native) > auditListCursorPositionBytes {
		return "", errInvalidAuditListCursor
	}

	aead, err := newAuditListCursorAEAD(key)
	if err != nil {
		return "", errInvalidAuditListCursor
	}
	frame := make([]byte, auditListCursorFrameBytes)
	frame[0] = 2
	binary.BigEndian.PutUint64(frame[1:9], uint64(anchor.UnixMicro()))
	copy(frame[9:25], position.snapshot[:])
	binary.BigEndian.PutUint16(frame[25:27], uint16(len(native))) // #nosec G115 -- native is at most auditListCursorPositionBytes, checked above.
	copy(frame[auditListCursorHeaderBytes:], native)

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", errInvalidAuditListCursor
	}
	sealed := aead.Seal(nonce, nonce, frame, binding[:])
	return auditListCursorPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openAuditListCursor(key, binding [32]byte, now time.Time, token string) (auditListPosition, time.Time, error) {
	if len(token) == 0 || len(token) > 1024 || !strings.HasPrefix(token, auditListCursorPrefix) {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	aead, err := newAuditListCursorAEAD(key)
	if err != nil {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	encoded := token[len(auditListCursorPrefix):]
	sealedBytes := aead.NonceSize() + auditListCursorFrameBytes + aead.Overhead()
	if len(encoded) != base64.RawURLEncoding.EncodedLen(sealedBytes) {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(sealed) != sealedBytes || base64.RawURLEncoding.EncodeToString(sealed) != encoded {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	frame, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], binding[:])
	if err != nil || len(frame) != auditListCursorFrameBytes || frame[0] != 2 {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}

	anchor := time.UnixMicro(int64(binary.BigEndian.Uint64(frame[1:9]))).UTC() // #nosec G115 -- the authenticated anchor is range-checked against now just below.
	now = now.UTC().Truncate(time.Microsecond)
	if !validAuditListCursorAnchor(now, anchor) {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	var snapshot [16]byte
	copy(snapshot[:], frame[9:25])
	if snapshot == ([16]byte{}) {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	nativeLength := int(binary.BigEndian.Uint16(frame[25:27]))
	if nativeLength == 0 || nativeLength > auditListCursorPositionBytes {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	positionEnd := auditListCursorHeaderBytes + nativeLength
	for _, padding := range frame[positionEnd:] {
		if padding != 0 {
			return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
		}
	}
	native := string(frame[auditListCursorHeaderBytes:positionEnd])
	position, err := audit.ParseCursor(native)
	if err != nil || position.IsZero() || position.Snapshot() == 0 || position.String() != native {
		return auditListPosition{}, time.Time{}, errInvalidAuditListCursor
	}
	return auditListPosition{after: position, snapshot: snapshot}, anchor, nil
}

func newAuditListCursorAEAD(key [32]byte) (cipher.AEAD, error) {
	if key == ([32]byte{}) {
		return nil, errInvalidAuditListCursor
	}
	derived := hmac.New(sha256.New, key[:])
	_, _ = derived.Write([]byte(auditListCursorKeyDomain))
	block, err := aes.NewCipher(derived.Sum(nil))
	if err != nil {
		return nil, errInvalidAuditListCursor
	}
	return cipher.NewGCM(block)
}

func validAuditListCursorAnchor(now, anchor time.Time) bool {
	if now.IsZero() || anchor.IsZero() || now.UTC().Year() < 1 || now.UTC().Year() > 9999 || anchor.UTC().Year() < 1 || anchor.UTC().Year() > 9999 {
		return false
	}
	return !now.Before(anchor) && now.Before(anchor.Add(auditListCursorLifetime))
}
