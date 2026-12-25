package sessionhttp_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type adminCreatePort struct {
	calls  int
	input  sessionhttp.AdminUserCreateInput
	result identity.UserCreateResult
	err    error
}

func (p *adminCreatePort) CreateUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserCreateInput, admit func(context.Context, identity.UserID) error) (identity.UserCreateResult, error) {
	p.calls++
	p.input = input
	if err := admit(ctx, "actual-admin"); err != nil {
		return identity.UserCreateResult{}, err
	}
	return p.result, p.err
}

func TestAdminUserCreateDistinctOutcomes(t *testing.T) {
	_, rate, c := adminStatusFixture(t)
	created := identity.UserCreateResult{CommandID: adminStatusCommand, CommitOutcome: identity.CommitOutcomeCommitted, User: identity.User{ID: "derived-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 1}}
	port := &adminCreatePort{result: created}
	c.Ban, c.Unban, c.Create, c.Creation = false, false, true, port
	h, document := adminStatusHandler(t, c)
	body := `{"schemaVersion":1,"fields":[{"name":"display_tag","kind":"string","value":"vip"}]}`
	w := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", body))
	var out struct {
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		User          struct {
			ID      identity.UserID `json:"id"`
			Version uint64          `json:"version"`
		} `json:"user"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.User.ID != "derived-user" || out.User.Version != 1 || out.CommitOutcome != "committed" || rate.operation != "identity.user.create" {
		t.Fatal("administrative create", w.Code, w.Body.String())
	}
	if port.input.SchemaVersion != 1 || len(port.input.Fields) != 1 || port.input.Fields[0].Name != "display_tag" || port.input.Fields[0].Value.Scalar.String != "vip" {
		t.Fatal("create changed the canonical body")
	}
	if code := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", `{"schemaVersion":1,"fields":[]}`)).Code; code != 200 {
		t.Fatal("create without fields refused", code)
	}
	for name, tc := range map[string]struct {
		err  error
		want int
	}{"reused key": {identity.ConflictError{}, 409}, "forbidden field": {identity.ForbiddenError{}, 403}, "invalid field": {identity.InvalidInputError{Field: "attributes"}, 400}} {
		port.err, port.result = tc.err, identity.UserCreateResult{}
		if code := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", body)).Code; code != tc.want {
			t.Fatal("create disposition", name, code)
		}
	}
	// A committed result that is not an initial active user is never shown;
	// the commit is still reported, without the user.
	port.err, port.result = nil, created
	port.result.User.Version = 2
	if w := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", body)); w.Code != 200 || strings.Contains(w.Body.String(), `"user"`) {
		t.Fatal("create disclosed a non-initial user", w.Code, w.Body.String())
	}
	port.result = created
	for _, bad := range []string{
		`{"fields":[]}`,
		`{"schemaVersion":0,"fields":[]}`,
		`{"schemaVersion":1}`,
		`{"schemaVersion":1,"fields":null}`,
		`{"schemaVersion":1,"fields":[],"userID":"chosen-by-client"}`,
	} {
		if code := serveAdminStatus(t, h, suspensionRequest("/v1/user/create", bad)).Code; code != 400 {
			t.Fatal("create admitted a malformed body", bad, code)
		}
	}
	r := suspensionRequest("/v1/user/create", body)
	r.Header.Del("X-CSRF-Token")
	calls := port.calls
	if code := serveAdminStatus(t, h, r).Code; code != 403 || port.calls != calls {
		t.Fatal("create without CSRF reached the owner", code)
	}
	if ops := document.Operations(); len(ops) != 1 || ops[0].Record.OperationID != "identity.user.create" || ops[0].Record.Idempotency != "keyed" || ops[0].Record.RatePolicy != "rate.admin" {
		t.Fatal("create metadata")
	}
}
