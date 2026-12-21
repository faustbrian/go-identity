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

// UserCreateRequest carries the original public creation request unchanged.
// The disposable fixture supplies its existing trusted ActorScope, explicit
// command/user IDs, schema and fields. These inputs confer no authority and
// must not contain real account data or credentials. Preserve all fields for
// an intentional exact retry; native creation owns validation and admission.
// The native underlying type also preserves optional trusted metadata when
// selected by the consumer's compatible public core version.
type UserCreateRequest identity.UserCreateRequest

// Format prevents diagnostics from traversing trusted context and user fields.
func (UserCreateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.UserCreateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of fixture inputs and trusted custody.
func (UserCreateRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: user create serialization denied")
}

// MarshalText denies implicit textual export of the original request.
func (UserCreateRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: user create serialization denied")
}

// IdentitytestUserCreate submits one explicit ordinary user creation through
// the fixture's existing public service and returns its native result/error.
// It allocates no identity, credential, store or authorization context, does
// not add a route, retry or recover, and does not infer a durable outcome.
// Native creation owns the initial active-user state, version, required effects
// and redaction. This is not signup, email verification or session issuance.
//
// No resource is acquired here. The test owns its isolated service/store and
// must register their cleanup before calling, including after partial setup.
// Parallel callers need independent command/user identities and fixture-owned
// namespaces; do not mutate borrowed request fields/context concurrently.
func IdentitytestUserCreate(owner testing.TB, ctx context.Context, service *identity.UserCreationService, req UserCreateRequest) (identity.UserCreateResult, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return identity.UserCreateResult{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	return service.UserCreate(ctx, identity.UserCreateRequest(req))
}
