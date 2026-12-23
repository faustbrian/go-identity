package identitytest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// UserDeleter is the native administrative deletion owner the fixture already
// constructed, such as a postgres AdminUserDeleteService. Defining it here
// keeps identitytest free of a storage dependency.
type UserDeleter interface {
	AdminUserDelete(ctx context.Context, request identity.AdminUserDeleteRequest) (identity.AdminUserDeleteResult, error)
}

// UserDeleteRequest carries the original administrative deletion request
// unchanged: the fixture's idempotency key, acting administrator, target,
// reason and the target's expected versions. These inputs confer no authority
// and must not contain real account data. Keep the whole request for an
// intentional exact retry; native deletion owns validation and admission.
type UserDeleteRequest identity.AdminUserDeleteRequest

// Format prevents diagnostics from traversing the idempotency key or users.
func (UserDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.UserDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of fixture inputs.
func (UserDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: user delete serialization denied")
}

// MarshalText denies implicit textual export of the original request.
func (UserDeleteRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: user delete serialization denied")
}

// IdentitytestUserDelete submits one explicit administrative user deletion
// through the fixture's existing native owner and returns its result and
// error unchanged. The native result is the committed pending admission: the
// target is suspended and deletion-pending and its consumers start pending;
// the helper does not drain them or report terminal deletion. Deletion stays
// bounded to the fixture's isolated tenant and store because the owner is the
// fixture's own. A repeat with the same request
// returns the native receipt of the original command; the helper adds no
// retry, recovery, route, authority, cascade drain or SQL of its own, and does
// not infer a durable outcome from an error.
//
// No resource is acquired here. The test owns its isolated owner and store and
// must register their cleanup before calling. Parallel callers need
// independent targets, keys and fixture-owned namespaces; do not mutate
// borrowed request fields or context concurrently.
func IdentitytestUserDelete(owner testing.TB, ctx context.Context, deleter UserDeleter, req UserDeleteRequest) (identity.AdminUserDeleteResult, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.AdminUserDeleteResult{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if deleter == nil || (reflect.ValueOf(deleter).Kind() == reflect.Pointer && reflect.ValueOf(deleter).IsNil()) {
		return identity.AdminUserDeleteResult{}, identity.InvalidInputError{Field: "deleter"}
	}
	return deleter.AdminUserDelete(ctx, identity.AdminUserDeleteRequest(req))
}
