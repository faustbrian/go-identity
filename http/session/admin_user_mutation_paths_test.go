package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

// adminMutationPort scripts both administrative create and update owners:
// how many times and as whom it admits, and the result it returns.
type adminMutationPort struct {
	calls   int
	admits  int
	actor   identity.UserID
	command identity.CommandID
	outcome identity.CommitOutcome
	user    identity.User
	err     error
}

func (p *adminMutationPort) admit(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
	for range p.admits {
		if err := admit(ctx, p.actor); err != nil {
			return err
		}
	}
	return nil
}

func (p *adminMutationPort) CreateUserWithAdmission(ctx context.Context, _ sessionhttp.AdminUserCreateInput, admit func(context.Context, identity.UserID) error) (identity.UserCreateResult, error) {
	p.calls++
	if err := p.admit(ctx, admit); err != nil {
		return identity.UserCreateResult{}, err
	}
	return identity.UserCreateResult{CommandID: p.command, CommitOutcome: p.outcome, User: p.user}, p.err
}

func (p *adminMutationPort) UpdateUserWithAdmission(ctx context.Context, _ sessionhttp.AdminUserUpdateInput, admit func(context.Context, identity.UserID) error) (identity.UserUpdateAdminResult, error) {
	p.calls++
	if err := p.admit(ctx, admit); err != nil {
		return identity.UserUpdateAdminResult{}, err
	}
	return identity.UserUpdateAdminResult{CommandID: p.command, CommitOutcome: p.outcome, User: p.user}, p.err
}

type adminMutationCase struct {
	name   string
	change func(*http.Request, *adminMutationPort, *adminStatusRate)
	status int
	code   string
	commit string
	user   bool
	allow  string
	retry  string
	calls  int
}

// Both administrative mutations refuse every malformed route, envelope and
// body before the owner, keep the exact rate decision, and report a commit
// only when the owner proves it, showing the user only when the projection is
// the initial or next version of the requested user.
func TestAdminUserMutationsMapEveryPath(t *testing.T) {
	for _, op := range []struct {
		path, body, badBody string
		create              bool
		user                identity.User
	}{
		{"/v1/user/create", `{"schemaVersion":1,"fields":[]}`, `{"schemaVersion":1,"fields":[],"userID":"x"}`, true,
			identity.User{ID: "derived-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 1}},
		{"/v1/user/update-admin", `{"userID":"target-user","expectedVersion":2,"fields":[{"name":"a","kind":"bool","value":true}]}`, `{"userID":"target-user","expectedVersion":2,"fields":[]}`, false,
			identity.User{ID: "target-user", TenantID: "tenant-a", Status: identity.StatusActive, Version: 3}},
	} {
		cases := []adminMutationCase{
			{name: "committed", status: 200, commit: "committed", user: true, calls: 1},
			{name: "other path", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.URL.Path = op.path + "s" }, status: 404, code: "not_found", commit: "none"},
			{name: "other method", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.Method = http.MethodPut }, status: 405, code: "method_not_allowed", commit: "none", allow: "POST"},
			{name: "query", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.URL.RawQuery = "a=b" }, status: 400, code: "invalid_request", commit: "none"},
			{name: "missing key", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.Header.Del("Idempotency-Key") }, status: 400, code: "invalid_request", commit: "none"},
			{name: "unmapped host", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.Host = "other.example" }, status: 421, code: "misdirected_request", commit: "none"},
			{name: "plain http", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.TLS = nil }, status: 421, code: "misdirected_request", commit: "none"},
			{name: "foreign origin", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) {
				r.Header.Set("Origin", "https://other.example")
			}, status: 403, code: "denied", commit: "none"},
			{name: "missing cookie", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.Header.Del("Cookie") }, status: 400, code: "invalid_request", commit: "none"},
			{name: "malformed body", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { setAdminBody(r, op.badBody) }, status: 400, code: "invalid_request", commit: "none"},
			{name: "missing synchronizer", change: func(r *http.Request, _ *adminMutationPort, _ *adminStatusRate) { r.Header.Del("X-CSRF-Token") }, status: 403, code: "denied", commit: "none"},
			{name: "rate limited", change: func(_ *http.Request, _ *adminMutationPort, rate *adminStatusRate) {
				rate.retry, rate.err = 2*time.Second, identityhttp.ErrRateLimited
			}, status: 429, code: "rate_limited", commit: "none", retry: "2", calls: 1},
			{name: "fractional rate hint", change: func(_ *http.Request, _ *adminMutationPort, rate *adminStatusRate) {
				rate.retry, rate.err = 1500*time.Millisecond, identityhttp.ErrRateLimited
			}, status: 503, code: "unavailable", commit: "none", calls: 1},
			{name: "rate store unavailable", change: func(_ *http.Request, _ *adminMutationPort, rate *adminStatusRate) {
				rate.err = errors.New("rate store down")
			}, status: 503, code: "unavailable", commit: "none", calls: 1},
			{name: "allowed with a retry hint", change: func(_ *http.Request, _ *adminMutationPort, rate *adminStatusRate) { rate.retry = time.Second }, status: 503, code: "unavailable", commit: "none", calls: 1},
			{name: "invalid actor", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) { p.actor = "" }, status: 503, code: "unavailable", commit: "none", calls: 1},
			{name: "admitted twice", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) { p.admits = 2 }, status: 503, code: "unavailable", commit: "none", calls: 1},
			{name: "never admitted", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) { p.admits = 0 }, status: 503, code: "unavailable", commit: "none", calls: 1},
			{name: "refused before admission", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) {
				p.admits, p.err = 0, identity.ForbiddenError{}
			}, status: 403, code: "denied", commit: "none", calls: 1},
			{name: "committed with owner error", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) { p.err = identity.UnavailableError{} }, status: 200, commit: "committed", calls: 1},
			{name: "committed foreign projection", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) { p.user.Version++ }, status: 200, commit: "committed", calls: 1},
			{name: "not committed", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) {
				p.outcome = identity.CommitOutcomeNotCommitted
			}, status: 409, code: "conflict", commit: "not_committed", calls: 1},
			{name: "conflict error", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) {
				p.outcome, p.err = identity.CommitOutcomeConflict, identity.ConflictError{}
			}, status: 409, code: "conflict", commit: "conflict", calls: 1},
			{name: "malformed command", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) {
				p.command, p.outcome = "not-a-command", identity.CommitOutcomeNotCommitted
			}, status: 409, code: "conflict", commit: "none", calls: 1},
			// A committed claim without a valid command may still have
			// committed: its outcome is unknown, and the command is not echoed.
			{name: "committed malformed command", change: func(_ *http.Request, p *adminMutationPort, _ *adminStatusRate) {
				p.command = "not-a-command"
			}, status: 503, code: "unavailable", commit: "unknown", calls: 1},
		}
		for _, tc := range cases {
			t.Run(op.path+"/"+tc.name, func(t *testing.T) {
				_, rate, c := adminStatusFixture(t)
				port := &adminMutationPort{admits: 1, actor: "actual-admin", command: adminStatusCommand, outcome: identity.CommitOutcomeCommitted, user: op.user}
				c.Ban, c.Unban = false, false
				if op.create {
					c.Create, c.Creation = true, port
				} else {
					c.UpdateAdmin, c.Update = true, port
				}
				feature, err := sessionhttp.NewAdminUserStatusFeature(c)
				if err != nil {
					t.Fatal(err)
				}
				h := feature.Operations()[0].Handler
				r := suspensionRequest(op.path, op.body)
				if tc.change != nil {
					tc.change(r, port, rate)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				var out map[string]json.RawMessage
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != tc.status || jsonString(out["error"]) != tc.code || jsonString(out["commitOutcome"]) != tc.commit ||
					(out["user"] != nil) != tc.user || w.Header().Get("Allow") != tc.allow || w.Header().Get("Retry-After") != tc.retry || port.calls != tc.calls ||
					w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
					t.Fatalf("status=%d calls=%d allow=%q retry=%q body=%s", w.Code, port.calls, w.Header().Get("Allow"), w.Header().Get("Retry-After"), w.Body.String())
				}
				if tc.commit == "committed" && jsonString(out["commandID"]) != adminStatusCommand {
					t.Fatal("committed mutation lost its command", w.Body.String())
				}
				if tc.commit == "unknown" && out["commandID"] != nil {
					t.Fatal("unbacked commit echoed the owner's command", w.Body.String())
				}
			})
		}
	}
}

func setAdminBody(r *http.Request, body string) {
	fresh := suspensionRequest(r.URL.Path, body)
	r.Body, r.ContentLength = fresh.Body, fresh.ContentLength
}

func jsonString(raw json.RawMessage) string {
	var s string
	if raw == nil || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
