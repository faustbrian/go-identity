package authorizationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	authorizationhttp "github.com/faustbrian/go-identity/http/authorization"
	"github.com/faustbrian/go-identity/session"
)

type userDeleteOwner struct {
	requests   []identity.AdminUserDeleteRequest
	admissions []session.AdminUserDeleteAdmission
	err        error
	// stale answers with a result for other versions than the request's.
	stale bool
}

func (o *userDeleteOwner) AdminUserDeleteWithAdmission(_ context.Context, r identity.AdminUserDeleteRequest, a session.AdminUserDeleteAdmission) (identity.AdminUserDeleteResult, error) {
	o.requests, o.admissions = append(o.requests, r), append(o.admissions, a)
	if o.err != nil {
		return identity.AdminUserDeleteResult{}, o.err
	}
	user := r.ExpectedUserVersion + 1
	if o.stale {
		user++
	}
	return identity.AdminUserDeleteResult{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1, UserVersion: user, AuthorityVersion: r.ExpectedAuthorityVersion + 1,
		PrivacyEpoch: r.ExpectedPrivacyEpoch + 1, LegalHold: true, LegalHoldVersion: r.ExpectedLegalHoldVersion, RetentionPolicyVersion: r.RetentionPolicyVersion, Status: identity.RevocationPending, ManifestVersion: identity.DeletionManifestVersion}, nil
}

type userDeleteOwners struct{ owner *userDeleteOwner }

func (o userDeleteOwners) UserDeleteOwner(tenant identity.TenantID) (authorizationhttp.UserDeleteOwner, error) {
	if tenant != "tenant-a" {
		return nil, errors.New("unknown tenant")
	}
	return o.owner, nil
}

type userDeleteFixture struct {
	*roleSetFixture
	deleter *userDeleteOwner
}

func newUserDeleteFixture(t *testing.T) *userDeleteFixture {
	t.Helper()
	f := &userDeleteFixture{roleSetFixture: newRoleSetFixture(t), deleter: &userDeleteOwner{}}
	f.config.UserDeleteOwners = userDeleteOwners{f.deleter}
	return f
}

func (f *userDeleteFixture) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := authorizationhttp.NewUserDeleteFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const userDeleteBody = `{"user_id":"user-b","reason":"abuse","expected_user_version":3,"expected_authority_version":4,"expected_privacy_epoch":1,"expected_legal_hold_version":1,"retention_policy_version":2}`

func (f *userDeleteFixture) request(body string) *http.Request {
	r := f.roleSetFixture.request(body)
	r.URL.Path = "/v1/admin/user-delete"
	r.RequestURI = ""
	return r
}

func TestUserDeleteSendsTheSessionActorAndAdmissionToTheOwner(t *testing.T) {
	f := newUserDeleteFixture(t)
	code, body, header := serve(t, f.handler(t), f.request(userDeleteBody))
	if code != 200 || header.Get("Cache-Control") != "no-store" {
		t.Fatal("deletion", code, body)
	}
	wire, _ := json.Marshal(body)
	if string(wire) != `{"authority_version":5,"cascade_id":"AgICAgICAgICAgICAgICAg","command_id":"AQEBAQEBAQEBAQEBAQEBAQ","generation":1,"legal_hold":true,"legal_hold_version":1,"privacy_epoch":2,"retention_policy_version":2,"status":"deletion-pending","user_version":4}` {
		t.Fatal("deletion response", string(wire))
	}
	if len(f.deleter.requests) != 1 {
		t.Fatal("owner not called once", len(f.deleter.requests))
	}
	got := f.deleter.requests[0]
	if got.Actor != "admin-a" || got.Target != "user-b" || got.Reason != "abuse" || got.ExpectedUserVersion != 3 || got.ExpectedAuthorityVersion != 4 || got.ExpectedPrivacyEpoch != 1 || got.ExpectedLegalHoldVersion != 1 || got.RetentionPolicyVersion != 2 {
		t.Fatal("owner request", got)
	}
	intent, err := authorizationhttp.UserDeleteIntent("tenant-a", got)
	if err != nil || f.deleter.admissions[0].Intent() != intent {
		t.Fatal("admission not bound to the request the owner executes", err)
	}
	if _, actor, ok := f.deleter.admissions[0].Actor(); !ok || actor != "admin-a" {
		t.Fatal("owner did not receive the prepared admission")
	}
	if len(f.rate.calls) != 1 || f.rate.calls[0] != "identity.admin.user-delete|tenant-a|admin-a" {
		t.Fatal("rate.admin not charged for the actor", f.rate.calls)
	}
}

// The deletion intent covers every request field and is domain-separated
// from the role set intent for the same tenant, actor, target and key.
func TestUserDeleteIntentIsBoundAndDomainSeparated(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("original-key"))
	if err != nil {
		t.Fatal(err)
	}
	r := identity.AdminUserDeleteRequest{IdempotencyKey: key, Actor: "admin-a", Target: "user-b", Reason: "abuse", ExpectedUserVersion: 3, ExpectedAuthorityVersion: 4, ExpectedPrivacyEpoch: 1, ExpectedLegalHoldVersion: 1, RetentionPolicyVersion: 2}
	intent, err := authorizationhttp.UserDeleteIntent("tenant-a", r)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*identity.AdminUserDeleteRequest){
		"target":    func(r *identity.AdminUserDeleteRequest) { r.Target = "user-c" },
		"actor":     func(r *identity.AdminUserDeleteRequest) { r.Actor = "admin-b" },
		"reason":    func(r *identity.AdminUserDeleteRequest) { r.Reason = "request" },
		"user":      func(r *identity.AdminUserDeleteRequest) { r.ExpectedUserVersion++ },
		"authority": func(r *identity.AdminUserDeleteRequest) { r.ExpectedAuthorityVersion++ },
		"privacy":   func(r *identity.AdminUserDeleteRequest) { r.ExpectedPrivacyEpoch++ },
		"hold":      func(r *identity.AdminUserDeleteRequest) { r.ExpectedLegalHoldVersion++ },
		"retention": func(r *identity.AdminUserDeleteRequest) { r.RetentionPolicyVersion++ },
		"key": func(r *identity.AdminUserDeleteRequest) {
			r.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("other-key"))
		},
	} {
		other := r
		mutate(&other)
		if moved, err := authorizationhttp.UserDeleteIntent("tenant-a", other); err != nil || moved == intent {
			t.Fatal("intent does not distinguish", name, err)
		}
	}
	if foreign, err := authorizationhttp.UserDeleteIntent("tenant-b", r); err != nil || foreign == intent {
		t.Fatal("intent does not distinguish another tenant", err)
	}
	roleKey, err := authorization.NewIdempotencyKey([]byte("original-key"))
	if err != nil {
		t.Fatal(err)
	}
	roles, err := authorizationhttp.RoleSetIntent("tenant-a", authorization.AdminUserRoleSetRequest{Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: "admin-a"}, Target: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-b"}, ExpectedVersion: 3, IdempotencyKey: roleKey})
	if err != nil || roles == intent {
		t.Fatal("deletion and role set intents collide", err)
	}
}

func TestUserDeleteMapsOwnerFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code int
		key  string
		want string
	}{
		"invalid":         {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteInvalidInput}, 400, "error", "invalid_request"},
		"refused":         {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteUnauthenticated}, 403, "error", "forbidden"},
		"forbidden":       {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteForbidden}, 403, "error", "forbidden"},
		"self":            {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteSelfTarget}, 403, "self_service", "/v1/deletion/request"},
		"conflict":        {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteConflict}, 409, "error", "conflict"},
		"sole-owner":      {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteSoleOwner}, 409, "error", "sole_owner"},
		"last-admin":      {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteLastAdministrator}, 409, "error", "last_administrator"},
		"unbounded":       {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteOwnershipUnbounded}, 409, "error", "ownership_unbounded"},
		"unavailable":     {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteUnavailable}, 503, "error", "unavailable"},
		"cancelled":       {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteCancelled}, 503, "error", "unavailable"},
		"foreign-error":   {errors.New("boom"), 202, "commit_outcome", "unknown"},
		"unknown":         {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteUnknownCommit, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}, 202, "command_id", "AQEBAQEBAQEBAQEBAQEBAQ"},
		"unknown-no-id":   {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteUnknownCommit}, 202, "commit_outcome", "unknown"},
		"self-error-code": {identity.AdminUserDeleteError{Kind: identity.AdminUserDeleteSelfTarget}, 403, "error", "self_target"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUserDeleteFixture(t)
			f.deleter.err = c.err
			if code, body, _ := serve(t, f.handler(t), f.request(userDeleteBody)); code != c.code || body[c.key] != c.want {
				t.Fatal("owner failure mapping", code, body)
			}
		})
	}
}

func TestUserDeleteRefusesBadTransportBeforeTheOwner(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*http.Request)
		body   string
		code   int
	}{
		"wrong-csrf":    {func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) }, userDeleteBody, 403},
		"no-csrf":       {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, userDeleteBody, 403},
		"no-origin":     {func(r *http.Request) { r.Header.Del("Origin") }, userDeleteBody, 403},
		"other-origin":  {func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, userDeleteBody, 403},
		"no-key":        {func(r *http.Request) { r.Header.Del("Idempotency-Key") }, userDeleteBody, 400},
		"no-cookie":     {func(r *http.Request) { r.Header.Del("Cookie") }, userDeleteBody, 403},
		"bearer":        {func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, userDeleteBody, 400},
		"query":         {func(r *http.Request) { r.URL.RawQuery = "x=1" }, userDeleteBody, 400},
		"extra-field":   {nil, strings.Replace(userDeleteBody, `"reason":"abuse"`, `"reason":"abuse","actor":"x"`, 1), 400},
		"missing-field": {nil, strings.Replace(userDeleteBody, `"reason":"abuse",`, ``, 1), 400},
		"null-reason":   {nil, strings.Replace(userDeleteBody, `"abuse"`, `null`, 1), 400},
		"spaced-reason": {nil, strings.Replace(userDeleteBody, `"abuse"`, `"two words"`, 1), 400},
		"zero-version":  {nil, strings.Replace(userDeleteBody, `"expected_user_version":3`, `"expected_user_version":0`, 1), 400},
		"get":           {func(r *http.Request) { r.Method = http.MethodGet }, userDeleteBody, 405},
		"unmapped-host": {func(r *http.Request) { r.Host = "other.example" }, userDeleteBody, 421},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUserDeleteFixture(t)
			r := f.request(c.body)
			if c.mutate != nil {
				c.mutate(r)
			}
			if code, body, _ := serve(t, f.handler(t), r); code != c.code || len(f.deleter.requests) != 0 {
				t.Fatal("bad transport reached the owner or mapped wrongly", code, body, len(f.deleter.requests))
			}
		})
	}
}

func TestUserDeleteEnforcesRateAdminBeforeTheOwner(t *testing.T) {
	f := newUserDeleteFixture(t)
	f.rate.retry, f.rate.err = 2*time.Second, identityhttp.ErrRateLimited
	code, body, header := serve(t, f.handler(t), f.request(userDeleteBody))
	if code != 429 || body["error"] != "rate_limited" || header.Get("Retry-After") != "2" || len(f.deleter.requests) != 0 {
		t.Fatal("rate.admin not enforced before the owner", code, body, header)
	}
}

func TestUserDeleteRefusesAStaleTOTPSession(t *testing.T) {
	f := newUserDeleteFixture(t)
	f.now = f.now.Add(14 * time.Minute)
	code, body, _ := serve(t, f.handler(t), f.request(userDeleteBody))
	if code != 403 || body["error"] != "forbidden" || len(f.deleter.requests) != 0 || len(f.rate.calls) != 0 {
		t.Fatal("stale TOTP session reached the owner", code, body)
	}
}

func TestUserDeleteFeatureRequiresItsDependenciesAndDocuments(t *testing.T) {
	for name, mutate := range map[string]func(*authorizationhttp.Config){
		"no-owners":  func(c *authorizationhttp.Config) { c.UserDeleteOwners = nil },
		"no-rate":    func(c *authorizationhttp.Config) { c.AdminRate = nil },
		"no-key":     func(c *authorizationhttp.Config) { c.CSRFKey = session.CSRFKey{} },
		"no-origins": func(c *authorizationhttp.Config) { c.TrustedOrigins = nil },
	} {
		f := newUserDeleteFixture(t)
		mutate(&f.config)
		if _, err := authorizationhttp.NewUserDeleteFeature(f.config); err == nil {
			t.Fatal("deletion built without", name)
		}
	}
	// It documents alone and beside the authorization feature's role set.
	f := newUserDeleteFixture(t)
	deletion, err := authorizationhttp.NewUserDeleteFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := authorizationhttp.NewFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	for name, features := range map[string][]identityhttp.Feature{"alone": {deletion}, "with-role-set": {deletion, roles}} {
		_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "test", Version: "1"}, identityhttp.FeatureServices{Features: features})
		if err != nil {
			t.Fatal(name, "does not document", err)
		}
		doc := string(document.JSON())
		if !strings.Contains(doc, "last_administrator") || !strings.Contains(doc, "/v1/deletion/request") || !strings.Contains(doc, "AdminUserDeleteCookie") {
			t.Fatal(name, "OpenAPI lacks the closed errors, self-service route or cookie scheme")
		}
	}
}

// An owner answer that fails validation came after its command ran, so the
// route reports an unknown commit with the command ID, never a 503.
func TestUserDeleteAnswersAnInvalidOwnerResultAsUnknown(t *testing.T) {
	f := newUserDeleteFixture(t)
	f.deleter.stale = true
	code, body, _ := serve(t, f.handler(t), f.request(userDeleteBody))
	if code != 202 || body["commit_outcome"] != "unknown" || body["command_id"] != "AQEBAQEBAQEBAQEBAQEBAQ" {
		t.Fatal("invalid owner result", code, body)
	}
}
