package identity

import "errors"

// AuditID is the exact case-sensitive opaque identity of an audit record. It
// carries no scope or permission. Audit access also requires the record's
// tenant and the caller's current policy. An empty ID is invalid.
type AuditID string

// ErrInvalidAuditID classifies invalid record IDs without retaining them.
var ErrInvalidAuditID = errors.New("identity: invalid audit ID")

// ParseAuditID preserves a 1..128 byte visible ASCII identifier unchanged.
func ParseAuditID(raw string) (AuditID, error) {
	id := AuditID(raw)
	if !id.Valid() {
		return "", ErrInvalidAuditID
	}
	return id, nil
}

// Valid tests only structural validity, not existence or authority.
func (id AuditID) Valid() bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '!' || id[i] > '~' {
			return false
		}
	}
	return true
}
