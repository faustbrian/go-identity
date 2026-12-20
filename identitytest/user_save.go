package identitytest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// UserSaveRequest carries one synthetic display-name update for the current
// subject in a disposable fixture. Context must come from the fixture's
// existing trusted authorization composition for identity.profile.update;
// these fields neither authenticate a user nor select a different subject.
// IdempotencyKey is the native canonical command ID. Preserve it, the schema
// and expected versions, and the exact name for an intentional retry.
type UserSaveRequest struct {
	TenantID        identity.TenantID
	Context         authorization.DecisionContext
	IdempotencyKey  identity.CommandID
	SchemaVersion   uint32
	ExpectedVersion uint64
	Name            string
}

// Format prevents diagnostics from traversing the trusted context or profile.
func (UserSaveRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.UserSaveRequest([REDACTED])")
}

// MarshalJSON prevents exporting fixture composition as wire data.
func (UserSaveRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: user save serialization denied")
}

// MarshalText prevents exporting fixture composition as wire data.
func (UserSaveRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: user save serialization denied")
}

// IdentitytestUserSave submits one name-only update using the caller's existing
// ProfileService. The native service owns admission, validation, version
// fencing, persistence, redaction and retries. The helper doesn't construct an
// authorization context, read the current version, change other fields,
// perform recovery or infer rollback. It returns the native result and error
// unchanged. The caller owns the disposable service, store and cleanup.
func IdentitytestUserSave(owner testing.TB, ctx context.Context, profiles *identity.ProfileService, req UserSaveRequest) (identity.ProfileUpdateResult, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.ProfileUpdateResult{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	return profiles.ProfileUpdate(ctx, identity.ProfileUpdateRequest{
		TenantID:        req.TenantID,
		Context:         req.Context,
		CommandID:       req.IdempotencyKey,
		SchemaVersion:   req.SchemaVersion,
		ExpectedVersion: req.ExpectedVersion,
		Name:            req.Name,
	})
}
