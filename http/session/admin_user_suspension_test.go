package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

func (p *adminStatusPort) SuspendUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	return p.run(ctx, input, admit, "identity.user.suspend", identity.StatusSuspended)
}

func (p *adminStatusPort) RestoreUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	return p.run(ctx, input, admit, "identity.user.restore", identity.StatusActive)
}

func suspensionRequest(path, body string) *http.Request {
	r := adminStatusRequest(true, body)
	r.URL.Path, r.RequestURI = path, path
	return r
}

func TestAdminUserSuspensionIsDistinctFromBan(t *testing.T) {
	p, rate, c := adminStatusFixture(t)
	c.Ban, c.Unban, c.Suspend, c.Restore, c.Native, c.Suspension = false, false, true, true, nil, p
	h, document := adminStatusHandler(t, c)
	w := serveAdminStatus(t, h, suspensionRequest("/v1/user/suspend", `{"userID":"target-user","reason":"policy-reason"}`))
	var out struct {
		User struct {
			Status string `json:"status"`
		} `json:"user"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.User.Status != "suspended" || rate.operation != "identity.user.suspend" || p.input.Reason != "policy-reason" || !p.input.ExpiresAt.IsZero() {
		t.Fatal("suspend did not reach suspended through its own operation", w.Code, w.Body.String())
	}
	w = serveAdminStatus(t, h, suspensionRequest("/v1/user/restore", `{"userID":"target-user","expectedVersion":2}`))
	if w.Code != 200 || rate.operation != "identity.user.restore" || p.input.ExpectedVersion != 2 {
		t.Fatal("restore did not use its own operation and version", w.Code, w.Body.String())
	}
	for path, body := range map[string]string{
		"/v1/user/suspend": `{"userID":"target-user","expectedVersion":2}`,
		"/v1/user/restore": `{"userID":"target-user","reason":"policy-reason"}`,
	} {
		if code := serveAdminStatus(t, h, suspensionRequest(path, body)).Code; code != 400 {
			t.Fatal("suspension route accepted the other stage's body", path, code)
		}
	}
	if code := serveAdminStatus(t, h, adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason"}`)).Code; code != 404 {
		t.Fatal("suspension selection exposed the ban route", code)
	}
	ids := []string{}
	for _, op := range document.Operations() {
		ids = append(ids, op.Record.OperationID)
	}
	if strings.Join(ids, ",") != "identity.user.suspend,identity.user.restore" && strings.Join(ids, ",") != "identity.user.restore,identity.user.suspend" {
		t.Fatal("selected suspension operations", ids)
	}
	missing := c
	missing.Suspension = nil
	if _, err := sessionhttp.NewAdminUserStatusFeature(missing); err == nil {
		t.Fatal("suspension selected without its owner")
	}
}
