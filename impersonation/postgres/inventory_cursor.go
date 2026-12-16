package impersonationpostgres

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

const grantInventoryCursorSize = 22 + sha256.Size

type inventoryCursorScope struct {
	tenant        identity.TenantID
	actor         identity.UserID
	policyID      string
	policyVersion uint64
	limit         int
	filter        inventoryFilter
}

func encodeInventoryCursor(key [32]byte, scope inventoryCursorScope, grant impersonation.GrantID) string {
	data := append(make([]byte, 0, grantInventoryCursorSize), string(grant)...)
	data = append(data, inventoryCursorMAC(key, scope, grant)...)
	return base64.RawURLEncoding.EncodeToString(data)
}

func parseInventoryCursor(key [32]byte, scope inventoryCursorScope, cursor string) (impersonation.GrantID, error) {
	if cursor == "" {
		return "", nil
	}
	if len(cursor) != base64.RawURLEncoding.EncodedLen(grantInventoryCursorSize) {
		return "", identity.ForbiddenError{}
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || len(data) != grantInventoryCursorSize {
		return "", identity.ForbiddenError{}
	}
	grant := impersonation.GrantID(data[:22])
	if !hmac.Equal(data[22:], inventoryCursorMAC(key, scope, grant)) || !validStoredGrantKey(scope.tenant, grant) {
		return "", identity.ForbiddenError{}
	}
	return grant, nil
}

func inventoryCursorMAC(key [32]byte, scope inventoryCursorScope, grant impersonation.GrantID) []byte {
	message := []byte("identity.impersonation.inventory-cursor/v1\x00")
	for _, field := range [...]string{string(scope.tenant), string(scope.actor), scope.policyID, string(grant)} {
		message = binary.AppendUvarint(message, uint64(len(field)))
		message = append(message, field...)
	}
	message = binary.AppendUvarint(message, scope.policyVersion)
	// #nosec G115 -- the only scope constructor validates limit to 1..100 first.
	message = binary.AppendUvarint(message, uint64(scope.limit))
	// An unfiltered cursor keeps the exact deployed v1 frame. A filtered
	// query appends its discriminator and exact identifier as a new frame.
	if scope.filter.actorID != "" {
		message = append(message, 1)
		message = binary.AppendUvarint(message, uint64(len(scope.filter.actorID)))
		message = append(message, string(scope.filter.actorID)...)
	} else if scope.filter.targetID != "" {
		message = append(message, 2)
		message = binary.AppendUvarint(message, uint64(len(scope.filter.targetID)))
		message = append(message, string(scope.filter.targetID)...)
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(message)
	return mac.Sum(nil)
}
