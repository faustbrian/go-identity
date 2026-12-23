package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// recordingDeleter stands in for the native owner. It records exactly what
// the helper submitted and returns a scripted result and error.
type recordingDeleter struct {
	calls  int
	got    identity.AdminUserDeleteRequest
	ctx    context.Context
	result identity.AdminUserDeleteResult
	err    error
}

func (d *recordingDeleter) AdminUserDelete(ctx context.Context, r identity.AdminUserDeleteRequest) (identity.AdminUserDeleteResult, error) {
	d.calls++
	d.got, d.ctx = r, ctx
	return d.result, d.err
}

func userDeleteRequest(t *testing.T) identitytest.UserDeleteRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("fixture-delete"))
	if err != nil {
		t.Fatal(err)
	}
	return identitytest.UserDeleteRequest{
		IdempotencyKey: key, Actor: "fixture-operator", Target: "fixture-target", Reason: "abuse",
		ExpectedUserVersion: 3, ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: 5, ExpectedLegalHoldVersion: 6, RetentionPolicyVersion: 7,
	}
}

func TestIdentitytestUserDeletePreservesNativeSubmissionAndResult(t *testing.T) {
	request := userDeleteRequest(t)
	want := identity.AdminUserDeleteResult{CommandID: "command", CascadeID: "cascade", Generation: 1, UserVersion: 4, Status: identity.RevocationPending}
	deleter := &recordingDeleter{result: want}
	type key struct{}
	ctx := context.WithValue(t.Context(), key{}, "fixture")
	got, err := identitytest.IdentitytestUserDelete(t, ctx, deleter, request)
	if err != nil || got != want || deleter.calls != 1 {
		t.Fatal("helper changed the native result or submission count", err)
	}
	if deleter.got != identity.AdminUserDeleteRequest(request) || deleter.ctx.Value(key{}) != "fixture" {
		t.Fatal("helper replaced the original request or context")
	}
}

func TestIdentitytestUserDeletePreservesNativeErrors(t *testing.T) {
	for _, kind := range []identity.AdminUserDeleteErrorKind{identity.AdminUserDeleteConflict, identity.AdminUserDeleteForbidden, identity.AdminUserDeleteUnknownCommit} {
		t.Run(string(kind), func(t *testing.T) {
			native := identity.AdminUserDeleteError{Kind: kind, CommandID: "command"}
			deleter := &recordingDeleter{err: native}
			got, err := identitytest.IdentitytestUserDelete(t, t.Context(), deleter, userDeleteRequest(t))
			var failure identity.AdminUserDeleteError
			if !errors.As(err, &failure) || failure != native || got != (identity.AdminUserDeleteResult{}) || deleter.calls != 1 {
				t.Fatal("helper relabeled, retried or invented a result for a native failure")
			}
		})
	}
}

func TestIdentitytestUserDeleteRefusesMissingOwnerOrDeleter(t *testing.T) {
	request := userDeleteRequest(t)
	var nilT *testing.T
	for name, owner := range map[string]testing.TB{"nil": nil, "typed nil": nilT} {
		deleter := &recordingDeleter{}
		_, err := identitytest.IdentitytestUserDelete(owner, t.Context(), deleter, request)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "owner" || deleter.calls != 0 {
			t.Fatal(name, "owner was accepted", err)
		}
	}
	var typedNil *recordingDeleter
	for name, deleter := range map[string]identitytest.UserDeleter{"nil": nil, "typed nil": typedNil} {
		_, err := identitytest.IdentitytestUserDelete(t, t.Context(), deleter, request)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "deleter" {
			t.Fatal(name, "deleter was accepted", err)
		}
	}
}

func TestIdentitytestUserDeleteRequestRedacts(t *testing.T) {
	request := userDeleteRequest(t)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(verb, request); text != "identitytest.UserDeleteRequest([REDACTED])" {
			t.Fatal("request formatting exposed fixture inputs", verb, text)
		}
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("JSON serialization was not denied")
	}
	if _, err := request.MarshalText(); err == nil {
		t.Fatal("text serialization was not denied")
	}
}
