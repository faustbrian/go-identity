package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type adminUpdatePort struct {
	calls  int
	input  sessionhttp.AdminUserUpdateInput
	result identity.UserUpdateAdminResult
	err    error
}

func (p *adminUpdatePort) UpdateUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserUpdateInput, admit func(context.Context, identity.UserID) error) (identity.UserUpdateAdminResult, error) {
	p.calls++
	p.input = input
	if err := admit(ctx, "actual-admin"); err != nil {
		return identity.UserUpdateAdminResult{}, err
	}
	return p.result, p.err
}

func TestAdminUserUpdateDistinctOutcomes(t *testing.T) {
	_, rate, c := adminStatusFixture(t)
	port := &adminUpdatePort{result: identity.UserUpdateAdminResult{CommandID: adminStatusCommand, CommitOutcome: identity.CommitOutcomeCommitted, User: identity.User{ID: "target-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 3}}}
	c.Ban, c.Unban, c.UpdateAdmin, c.Update = false, false, true, port
	h, document := adminStatusHandler(t, c)
	body := `{"userID":"target-user","expectedVersion":2,"fields":[{"name":"display_tag","kind":"string","value":"vip"}]}`
	w := serveAdminStatus(t, h, suspensionRequest("/v1/user/update-admin", body))
	var out map[string]json.RawMessage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 3 || out["user"] == nil || rate.operation != "identity.user.update-admin" {
		t.Fatal("administrative update", w.Code, w.Body.String())
	}
	if port.input.ExpectedVersion != 2 || len(port.input.Fields) != 1 || port.input.Fields[0].Name != "display_tag" || port.input.Fields[0].Value.Scalar.String != "vip" {
		t.Fatal("update changed the canonical body")
	}
	for name, tc := range map[string]struct {
		err  error
		want int
	}{"stale": {identity.ConflictError{}, 409}, "forbidden field": {identity.ForbiddenError{}, 403}} {
		port.err, port.result = tc.err, identity.UserUpdateAdminResult{}
		if code := serveAdminStatus(t, h, suspensionRequest("/v1/user/update-admin", body)).Code; code != tc.want {
			t.Fatal("update disposition", name, code)
		}
	}
	for _, bad := range []string{
		`{"userID":"target-user","expectedVersion":2,"fields":[]}`,
		`{"userID":"target-user","fields":[{"name":"display_tag","kind":"string","value":"vip"}]}`,
		`{"userID":"target-user","expectedVersion":2,"fields":[{"name":"display_tag","kind":"string","value":"vip"}],"status":"banned"}`,
	} {
		if code := serveAdminStatus(t, h, suspensionRequest("/v1/user/update-admin", bad)).Code; code != 400 {
			t.Fatal("update admitted a malformed body", bad, code)
		}
	}
	r := suspensionRequest("/v1/user/update-admin", body)
	r.Header.Del("X-CSRF-Token")
	calls := port.calls
	if code := serveAdminStatus(t, h, r).Code; code != 403 || port.calls != calls {
		t.Fatal("update without CSRF reached the owner", code)
	}
	if ops := document.Operations(); len(ops) != 1 || ops[0].Record.OperationID != "identity.user.update-admin" || ops[0].Record.Idempotency != "keyed" {
		t.Fatal("update metadata")
	}
	_ = http.MethodPost
}
