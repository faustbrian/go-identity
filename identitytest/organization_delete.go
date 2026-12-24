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

// OrganizationDeleteOutcome is the repeat-safe result of deleting one
// isolated organization fixture. The zero value is invalid.
type OrganizationDeleteOutcome uint8

const (
	// OrganizationDeleteCompleted reports that this call or an earlier one
	// finished the organization's native deletion.
	OrganizationDeleteCompleted OrganizationDeleteOutcome = iota + 1
	// OrganizationDeleteAbsent reports that the fixture store has no such
	// organization, or none this deleter may see.
	OrganizationDeleteAbsent
)

// OrganizationFixtureDeleter is the fixture's native deletion driver, such as
// the Reference test graph's deleter, which runs the real archive, legal-hold,
// plan, admission and closure owners. Defining it here keeps identitytest
// free of an organization or storage dependency.
//
// Implementations must drive the real native deletion lifecycle through the
// fixture's own owners: archive, legal hold, deletion plan, admission with a
// fresh action proof, consumer acknowledgements and closure. They must not
// write deletion state directly or skip an owner's checks; fixture-only work
// is limited to moving time the owners read, such as the restoration window.
//
// DeleteOrganizationFixture must be repeat-safe: deleting a deleted or unknown
// organization is OrganizationDeleteAbsent or OrganizationDeleteCompleted,
// never a second deletion. While native closure still waits on lifecycle
// consumers it returns an error and no outcome; a later call resumes it.
type OrganizationFixtureDeleter interface {
	DeleteOrganizationFixture(ctx context.Context, request OrganizationDeleteRequest) (OrganizationDeleteResult, error)
}

// OrganizationDeleteRequest names one isolated organization fixture. It takes
// no idempotency key: the deleter derives its native keys from the fixture.
type OrganizationDeleteRequest struct {
	// OrganizationID is the exact native 1..128-byte UTF-8 selector,
	// excluding ASCII control characters and spaces.
	OrganizationID string
}

// Format prevents diagnostics from printing the fixture selector.
func (OrganizationDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OrganizationDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of fixture inputs.
func (OrganizationDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: organization delete serialization denied")
}

// MarshalText denies implicit textual export of fixture inputs.
func (OrganizationDeleteRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: organization delete serialization denied")
}

// OrganizationDeleteResult carries the repeat-safe deletion outcome.
type OrganizationDeleteResult struct {
	Outcome OrganizationDeleteOutcome
}

// IdentitytestOrganizationDelete deletes one isolated organization fixture
// through the fixture's native deletion driver and returns its outcome. It
// validates the selector, then hands it to the deleter unchanged; it adds no
// route, authority, SQL, retry or cascade drain of its own. A deleter answer
// without an error must carry a valid outcome, or the helper refuses it, so a
// test never reads a zero outcome as success.
//
// The caller must pass a deleter bound to its own isolated fixture store; the
// helper cannot check that. Parallel callers need independent organizations.
func IdentitytestOrganizationDelete(owner testing.TB, ctx context.Context, deleter OrganizationFixtureDeleter, req OrganizationDeleteRequest) (OrganizationDeleteResult, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return OrganizationDeleteResult{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if deleter == nil || (reflect.ValueOf(deleter).Kind() == reflect.Pointer && reflect.ValueOf(deleter).IsNil()) {
		return OrganizationDeleteResult{}, identity.InvalidInputError{Field: "deleter"}
	}
	if ctx == nil {
		return OrganizationDeleteResult{}, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return OrganizationDeleteResult{}, err
	}
	if !validOrganizationUpdateID(req.OrganizationID) {
		return OrganizationDeleteResult{}, identity.InvalidInputError{Field: "organization_id"}
	}
	out, err := deleter.DeleteOrganizationFixture(ctx, req)
	if err != nil {
		return OrganizationDeleteResult{}, err
	}
	if out.Outcome != OrganizationDeleteCompleted && out.Outcome != OrganizationDeleteAbsent {
		return OrganizationDeleteResult{}, identity.UnavailableError{}
	}
	return out, nil
}
