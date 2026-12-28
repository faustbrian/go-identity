package sessionhttp_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

func firstOperation(t *testing.T, ops []identityhttp.OperationDescriptor, err error) http.Handler {
	t.Helper()
	if err != nil || len(ops) == 0 {
		t.Fatal("construct operations", err)
	}
	return ops[0].Handler
}

func featureHandler(t *testing.T, f identityhttp.Feature, err error) http.Handler {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return firstOperation(t, f.Operations(), nil)
}

func descriptorHandler(t *testing.T, op identityhttp.OperationDescriptor, err error) http.Handler {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return op.Handler
}

// nilRequestGuardFiles lists the package sources whose handlers refuse a nil
// request, so a new handler cannot skip the table below.
func nilRequestGuardFiles(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "r == nil || r.URL == nil") {
			files[name] = true
		}
	}
	return files
}

// Every operation handler that a caller can invoke directly refuses a nil
// request and a request without a URL as 400 invalid_request, without
// panicking or reaching its owner.
func TestOperationHandlersRefuseNilRequestAndURL(t *testing.T) {
	covered := map[string]bool{}
	defer func() {
		guarded := nilRequestGuardFiles(t)
		for file := range guarded {
			if !covered[file] {
				t.Errorf("%s guards nil requests but has no row", file)
			}
		}
		for file := range covered {
			if !guarded[file] {
				t.Errorf("%s has a row but no nil request guard", file)
			}
		}
	}()
	for _, tc := range []struct {
		name, file string
		handler    func(*testing.T) http.Handler
	}{
		{"admin session list", "admin_session_list.go", func(t *testing.T) http.Handler {
			_, _, c := adminSessionListFixture(t)
			f, err := sessionhttp.NewAdminSessionListFeature(c)
			return featureHandler(t, f, err)
		}},
		{"admin session revoke", "admin_session_revoke.go", func(t *testing.T) http.Handler {
			_, _, c := adminSessionRevokeFixture(t)
			f, err := sessionhttp.NewAdminSessionRevokeFeature(c)
			return featureHandler(t, f, err)
		}},
		{"admin session revoke all", "admin_session_revoke_all.go", func(t *testing.T) http.Handler {
			_, _, c := adminSessionRevokeAllFixture(t)
			f, err := sessionhttp.NewAdminSessionRevokeAllFeature(c)
			return featureHandler(t, f, err)
		}},
		{"admin user status", "admin_user_status.go", func(t *testing.T) http.Handler {
			_, _, c := adminStatusFixture(t)
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err)
		}},
		{"admin user create", "admin_user_create.go", func(t *testing.T) http.Handler {
			_, _, c := adminStatusFixture(t)
			c.Ban, c.Unban, c.Create, c.Creation = false, false, true, &adminMutationPort{}
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err)
		}},
		{"admin user update", "admin_user_update.go", func(t *testing.T) http.Handler {
			_, _, c := adminStatusFixture(t)
			c.Ban, c.Unban, c.UpdateAdmin, c.Update = false, false, true, &adminMutationPort{}
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err)
		}},
		{"admin user read", "admin_user_read.go", func(t *testing.T) http.Handler {
			_, rate, c := adminStatusFixture(t)
			f, err := sessionhttp.NewAdminUserReadFeature(sessionhttp.AdminUserReadConfig{Network: c.Network, OriginalCookieName: c.OriginalCookieName, Native: &adminReadScripted{}, Rate: rate, MaximumDuration: c.MaximumDuration, Get: true})
			return featureHandler(t, f, err)
		}},
		{"admin user anonymize", "admin_user_anonymize.go", func(t *testing.T) http.Handler {
			_, _, c := anonymizeFixture(t)
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			return featureHandler(t, f, err)
		}},
		{"audit get", "audit_get.go", func(t *testing.T) http.Handler {
			_, _, c := auditGetFixture(t)
			op, err := sessionhttp.NewAuditGetOperation(c)
			return descriptorHandler(t, op, err)
		}},
		{"audit export", "audit_export.go", func(t *testing.T) http.Handler {
			_, _, c := auditExportFixture(t)
			op, err := sessionhttp.NewAuditExportOperation(c)
			return descriptorHandler(t, op, err)
		}},
		{"audit list", "audit_list.go", func(t *testing.T) http.Handler {
			_, _, c := auditListFixture(t)
			op, err := sessionhttp.NewAuditListOperation(c)
			return descriptorHandler(t, op, err)
		}},
		{"audit search", "audit_search.go", func(t *testing.T) http.Handler {
			_, _, op := auditSearchTransportFixture(t)
			return op.Handler
		}},
		{"audit legal hold", "audit_legal_hold.go", func(t *testing.T) http.Handler {
			_, _, policy := auditPolicyFixture(t)
			ops, err := sessionhttp.NewAuditLegalHoldOperations(sessionhttp.AuditLegalHoldConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName, Native: &legalHoldNative{}, Rate: &legalHoldRate{}, MaximumDuration: policy.MaximumDuration})
			return firstOperation(t, ops, err)
		}},
		{"audit retention policy update", "audit_retention_policy_update.go", func(t *testing.T) http.Handler {
			_, _, c := auditPolicyFixture(t)
			op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c)
			return descriptorHandler(t, op, err)
		}},
		{"deletion", "deletion.go", func(t *testing.T) http.Handler {
			ops, err := sessionhttp.NewDeletionOperations(newDeletionFixture(t).config)
			return firstOperation(t, ops, err)
		}},
		{"cookie label update", "cookie_label_update.go", func(t *testing.T) http.Handler {
			_, _, c, _ := m38LabelConfig(t)
			return m38LabelHandler(t, c)
		}},
		{"durable last login method", "last_login_method_durable.go", func(t *testing.T) http.Handler {
			_, _, c, _ := durableMethodConfig(t)
			f, err := sessionhttp.NewDurableLastLoginMethodFeature(c)
			return featureHandler(t, f, err)
		}},
		{"locale preference get", "locale_preference.go", func(t *testing.T) http.Handler {
			_, h := localePreferenceFixture(t, http.MethodGet)
			return h
		}},
		{"privacy archive hold", "privacy_archive_hold.go", func(t *testing.T) http.Handler {
			_, _, c := archiveHoldFixture(t)
			return archiveHoldOperation(t, c, true).Handler
		}},
		{"privacy export request", "privacy_export_request.go", func(t *testing.T) http.Handler {
			op, err := sessionhttp.NewPrivacyExportRequestOperation(newPrivacyRequestFixture(t).config)
			return descriptorHandler(t, op, err)
		}},
		{"self revoke", "self_revoke.go", func(t *testing.T) http.Handler { return selfRevokeFixture(t, &selfRevokeOwner{}, &selfRevokeRate{}) }},
		{"self revoke other", "self_revoke_set.go", func(t *testing.T) http.Handler {
			return selfRevokeSetFixture(t, false, &selfRevokeSetOwner{}, &selfRevokeSetRate{}).Handler
		}},
		{"self session list", "self_session_list.go", func(t *testing.T) http.Handler {
			_, _, c := m38SelfListConfig(t)
			return m38SelfListHandler(t, c)
		}},
	} {
		covered[tc.file] = true
		t.Run(tc.name, func(t *testing.T) {
			h := tc.handler(t)
			for name, r := range map[string]*http.Request{"nil request": nil, "nil URL": {Method: http.MethodPost, Header: http.Header{}, URL: (*url.URL)(nil)}} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"invalid_request"`) || len(w.Header().Values("Set-Cookie")) != 0 {
					t.Fatalf("%s: status=%d body=%s", name, w.Code, w.Body.String())
				}
			}
		})
	}
}
