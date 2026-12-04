package identity

import "errors"

// InvestigationID identifies an authorized audit investigation. It is not
// an audit record ID, a command key or a credential and conveys no authority.
// The zero value is invalid.
type InvestigationID string

// ErrInvalidInvestigationID classifies invalid identifiers without retaining input.
var ErrInvalidInvestigationID = errors.New("identity: invalid investigation ID")

// ParseInvestigationID accepts 1..128 visible ASCII bytes and preserves case.
func ParseInvestigationID(raw string) (InvestigationID, error) {
	id := InvestigationID(raw)
	if !id.Valid() {
		return "", ErrInvalidInvestigationID
	}
	return id, nil
}

// Valid checks the identifier's shape, not existence, scope or permission.
func (id InvestigationID) Valid() bool {
	return AuditID(id).Valid()
}
