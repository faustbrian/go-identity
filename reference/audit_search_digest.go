package reference

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func auditSearchQueryDigest(key [32]byte, normalized AuditSearchRequest) ([32]byte, error) {
	// The digest identifies the search intent, not the current page. HMAC keeps
	// private, guessable predicate values from becoming an offline lookup.
	encoded, err := json.Marshal(struct {
		TenantID    identity.TenantID
		From, To    time.Time
		EventTypes  []string
		ActorIDs    []identity.ActorID
		SubjectIDs  []identity.UserID
		ResourceIDs []string
		Fields      []AuditFieldName
		Limit       uint32
	}{
		TenantID: normalized.TenantID, From: normalized.From, To: normalized.To, Limit: normalized.Limit,
		EventTypes: normalized.Predicates.EventTypes, ActorIDs: normalized.Predicates.ActorIDs,
		SubjectIDs: normalized.Predicates.SubjectIDs, ResourceIDs: normalized.Predicates.ResourceIDs,
		Fields: normalized.Projection.Fields,
	})
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(encoded)
	digest := hmac.New(sha256.New, key[:])
	_, _ = digest.Write([]byte("identity.audit.search/query/v1\x00"))
	_, _ = digest.Write(encoded)
	return [32]byte(digest.Sum(nil)), nil
}
