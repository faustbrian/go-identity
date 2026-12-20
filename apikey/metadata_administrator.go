package apikey

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
)

// AdministrativeGetRequest explicitly selects another user in the authenticated
// tenant. UserID is a target, never an actor override. The native owner must
// authenticate the real current human and independently authorize that exact
// target and configuration. This read returns no credential or effective grant.
type AdministrativeGetRequest struct {
	Authentication Authentication
	UserID         identity.UserID
	KeyID          KeyID
	CorrelationID  string
}

// Validate checks bounded shape only; it grants no administrator authority.
func (r AdministrativeGetRequest) Validate() error {
	if !scope(string(r.UserID), 128) {
		return ErrInvalid
	}
	return (GetRequest{Authentication: r.Authentication, KeyID: r.KeyID, CorrelationID: r.CorrelationID}).Validate()
}

// AdministrativeListRequest selects one exact user and bounded live-view page.
// Cursor is only a position bound to the real actor, target and configurations.
// Every page must repeat current tenant, human, owner and policy admission.
type AdministrativeListRequest struct {
	Authentication   Authentication
	UserID           identity.UserID
	ConfigurationIDs []string
	Cursor           string
	Limit            uint16
	CorrelationID    string
}

// Validate bounds inputs before lookup or allocation, without authorizing them.
func (r AdministrativeListRequest) Validate() error {
	if !scope(string(r.UserID), 128) {
		return ErrInvalid
	}
	return (ListRequest{Authentication: r.Authentication, ConfigurationIDs: r.ConfigurationIDs, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}).Validate()
}

// AdministrativeMetadataService is a separately selected read-only profile.
// It must distinguish the real human from the explicitly selected active user,
// authorize exact administrative target access as well as configuration access,
// and return only safe stored metadata. Missing and unauthorized targets both
// deny. It performs no key verification, debit, mutation or secret operation.
// Implementations honor bounded contexts and support independent concurrent calls.
type AdministrativeMetadataService interface {
	GetForUser(context.Context, AdministrativeGetRequest) (GetResult, error)
	ListForUser(context.Context, AdministrativeListRequest) (ListResult, error)
}

func (AdministrativeGetRequest) Format(s fmt.State, _ rune) {
	if _, err := io.WriteString(s, "apikey.AdministrativeGetRequest(redacted)"); err != nil {
		return
	}
}
func (AdministrativeGetRequest) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (AdministrativeListRequest) Format(s fmt.State, _ rune) {
	if _, err := io.WriteString(s, "apikey.AdministrativeListRequest(redacted)"); err != nil {
		return
	}
}
func (AdministrativeListRequest) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
