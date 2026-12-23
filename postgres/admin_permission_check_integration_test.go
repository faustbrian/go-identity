//go:build integration

package postgres

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v5"
)

func adminCheckRequest(actor, subject string, tenant authorization.TenantID, rev authorization.Revision) authorization.AdminPermissionCheckRequest {
	return authorization.AdminPermissionCheckRequest{
		Actor: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)},
		Context: authorization.DecisionContext{PolicyRevision: rev, Request: authorization.Request{
			Subject:     authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(subject)},
			Action:      "document.read",
			Tenant:      tenant,
			Resource:    authorization.Resource{Type: "document", ID: "doc-1"},
			Environment: authorization.Environment{Time: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)},
		}},
	}
}

func adminCheckKind(err error) authorization.AdminPermissionCheckErrorKind {
	if failure, ok := err.(*authorization.AdminPermissionCheckError); ok {
		return failure.Kind()
	}
	return 0
}

func TestAdminPermissionCheckReturnsOnlyTheDecision(t *testing.T) {
	f := newAdminRoleFixture(t)
	f.policy.checkers = map[authorization.SubjectID]bool{"admin": true, "suspended": true}
	for subject, want := range map[string]authorization.Outcome{
		"target":    authorization.Allow,
		"admin":     authorization.Deny,
		"suspended": authorization.Deny, // NotApplicable is reported as Deny.
	} {
		r := adminCheckRequest("admin", subject, authorization.TenantID(adminRoleTenant), 9)
		out, err := f.service.AdminPermissionCheck(f.ctx, r)
		if err != nil || out.Validate(9) != nil || !reflect.DeepEqual(out.Decision, authorization.Decision{Outcome: want, Revision: 9}) {
			t.Fatal("permission check for", subject, out, err)
		}
	}
}

func TestAdminPermissionCheckRefusesNonAdministratorsAndForeignQuestions(t *testing.T) {
	f := newAdminRoleFixture(t)
	f.policy.checkers = map[authorization.SubjectID]bool{"admin": true, "suspended": true}
	for name, c := range map[string]struct {
		request authorization.AdminPermissionCheckRequest
		want    authorization.AdminPermissionCheckErrorKind
	}{
		"not-allowed":    {adminCheckRequest("target", "target", authorization.TenantID(adminRoleTenant), 9), authorization.AdminPermissionCheckForbidden},
		"inactive-actor": {adminCheckRequest("suspended", "target", authorization.TenantID(adminRoleTenant), 9), authorization.AdminPermissionCheckForbidden},
		"unknown-actor":  {adminCheckRequest("nobody", "target", authorization.TenantID(adminRoleTenant), 9), authorization.AdminPermissionCheckForbidden},
		"other-tenant":   {adminCheckRequest("admin", "target", "tenant-b", 9), authorization.AdminPermissionCheckInvalidInput},
		"stale-revision": {adminCheckRequest("admin", "target", authorization.TenantID(adminRoleTenant), 8), authorization.AdminPermissionCheckInvalidInput},
		"service-actor": {func() authorization.AdminPermissionCheckRequest {
			r := adminCheckRequest("admin", "target", authorization.TenantID(adminRoleTenant), 9)
			r.Actor.Kind = authorization.SubjectServiceAccount
			return r
		}(), authorization.AdminPermissionCheckInvalidInput},
		"missing-revision": {adminCheckRequest("admin", "target", authorization.TenantID(adminRoleTenant), 0), authorization.AdminPermissionCheckInvalidInput},
	} {
		calls := f.policy.calls
		if out, err := f.service.AdminPermissionCheck(f.ctx, c.request); adminCheckKind(err) != c.want || !reflect.DeepEqual(out, authorization.AdminPermissionCheckResult{}) {
			t.Fatal("permission check admitted", name, out, err)
		}
		// A refused actor never gets the evaluated question decided.
		if c.want == authorization.AdminPermissionCheckForbidden && f.policy.calls-calls != 1 {
			t.Fatal("evaluated question decided for a refused actor", name, f.policy.calls-calls)
		}
	}
	var entry map[string]any
	first, _, _ := bytes.Cut(f.log.Bytes(), []byte("\n"))
	if err := json.Unmarshal(first, &entry); err != nil || entry["event"] != "identity.admin.permission-check.denied" || entry["level"] != "WARN" {
		t.Fatal("refused check not logged", f.log.String(), err)
	}
	if bytes.Contains(f.log.Bytes(), []byte("document")) || bytes.Contains(f.log.Bytes(), []byte("doc-1")) {
		t.Fatal("denial record leaks the evaluated question", f.log.String())
	}
}
