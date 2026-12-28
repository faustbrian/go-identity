package sessionhttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

var selfRevokeCommandID = regexp.MustCompile(`"commandID":"[A-Za-z0-9_-]{22}"`)

type cancelledRow struct {
	name    string
	handler func(*testing.T) (http.Handler, func() int)
	request func(*testing.T) *http.Request
	body    string
}

// A request whose context is already cancelled never reaches the owner or
// the rate limiter: decoding refuses it, and the handler answers 503
// unavailable without committing anything or issuing a cookie.
func TestOperationHandlersRefuseCancelledContextBeforeOwners(t *testing.T) {
	var labelRequest func(*testing.T) *http.Request
	for _, tc := range []cancelledRow{
		{"admin session revoke", func(t *testing.T) (http.Handler, func() int) {
			p, rate, c := adminSessionRevokeFixture(t)
			f, err := sessionhttp.NewAdminSessionRevokeFeature(c)
			return featureHandler(t, f, err), func() int { return p.calls + rate.calls }
		}, func(*testing.T) *http.Request {
			return adminSessionRevokeRequest(`{"userID":"target-user","sessionID":"target-session"}`)
		}, `{"error":"unavailable"}`},
		{"admin session revoke all", func(t *testing.T) (http.Handler, func() int) {
			p, rate, c := adminSessionRevokeAllFixture(t)
			f, err := sessionhttp.NewAdminSessionRevokeAllFeature(c)
			return featureHandler(t, f, err), func() int { return p.calls + rate.calls }
		}, func(*testing.T) *http.Request { return adminSessionRevokeAllRequest(`{"userID":"target-user"}`) }, `{"error":"unavailable"}`},
		{"admin user anonymize", func(t *testing.T) (http.Handler, func() int) {
			n, rate, c := anonymizeFixture(t)
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			return featureHandler(t, f, err), func() int { return n.calls + rate.calls }
		}, func(*testing.T) *http.Request { return anonymizeRequest(anonymizeBody) }, `{"commitOutcome":"none","error":"unavailable"}`},
		{"admin user ban", func(t *testing.T) (http.Handler, func() int) {
			p, rate, c := adminStatusFixture(t)
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err), func() int { return p.calls + rate.calls }
		}, func(*testing.T) *http.Request {
			return adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason","expiresAt":"2026-12-01T00:00:00.123456Z"}`)
		}, `{"commitOutcome":"none","error":"unavailable"}`},
		{"audit export", func(t *testing.T) (http.Handler, func() int) {
			n, rate, c := auditExportFixture(t)
			op, err := sessionhttp.NewAuditExportOperation(c)
			return descriptorHandler(t, op, err), func() int { return n.calls + rate.calls }
		}, func(*testing.T) *http.Request { return auditExportRequest(auditExportJSON) }, `{"error":"unavailable"}`},
		{"audit legal hold create", func(t *testing.T) (http.Handler, func() int) {
			_, _, policy := auditPolicyFixture(t)
			n, rate := &legalHoldNative{admissions: 1}, &legalHoldRate{}
			ops, err := sessionhttp.NewAuditLegalHoldOperations(sessionhttp.AuditLegalHoldConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName, Native: n, Rate: rate, MaximumDuration: policy.MaximumDuration})
			return firstOperation(t, ops, err), func() int { return n.calls + rate.calls }
		}, func(t *testing.T) *http.Request {
			return legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", legalHoldCreateBody, true)
		}, `{"error":"unavailable"}`},
		{"audit retention policy update", func(t *testing.T) (http.Handler, func() int) {
			n, rate, c := auditPolicyFixture(t)
			op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c)
			return descriptorHandler(t, op, err), func() int { return n.calls + rate.calls }
		}, func(*testing.T) *http.Request { return auditPolicyRequest(auditPolicyBody) }, `{"error":"unavailable"}`},
		{"locale preference get", func(t *testing.T) (http.Handler, func() int) {
			n, h := localePreferenceFixture(t, http.MethodGet)
			return h, func() int { return n.calls }
		}, func(*testing.T) *http.Request { return localePreferenceRequest(http.MethodGet) }, `{"error":"unavailable"}`},
		{"locale preference set", func(t *testing.T) (http.Handler, func() int) {
			n, h := localePreferenceFixture(t, http.MethodPut)
			return h, func() int { return n.calls }
		}, func(*testing.T) *http.Request { return localePreferenceRequest(http.MethodPut) }, `{"error":"unavailable"}`},
		{"cookie label update", func(t *testing.T) (http.Handler, func() int) {
			f, p, c, proof := m38LabelConfig(t)
			labelRequest = func(*testing.T) *http.Request {
				return m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Laptop"}`)
			}
			return m38LabelHandler(t, c), func() int { return p.calls }
		}, func(t *testing.T) *http.Request { return labelRequest(t) }, `{"error":"unavailable"}`},
		{"privacy archive hold", func(t *testing.T) (http.Handler, func() int) {
			n, rate, c := archiveHoldFixture(t)
			return archiveHoldOperation(t, c, true).Handler, func() int { return n.calls + rate.calls }
		}, func(*testing.T) *http.Request { return archiveHoldRequest(archiveHoldBody, true) }, `{"error":"unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, owners := tc.handler(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, tc.request(t).WithContext(ctx))
			if w.Code != http.StatusServiceUnavailable || w.Body.String() != tc.body+"\n" || owners() != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d owners=%d cookies=%d body=%q", w.Code, owners(), len(w.Header().Values("Set-Cookie")), w.Body.String())
			}
		})
	}
}

type cancelAfterStatus struct {
	*adminStatusPort
	cancel func()
	skip   bool
}

func (p cancelAfterStatus) BanUserWithAdmission(ctx context.Context, in sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	if p.skip {
		p.calls++
		p.cancel()
		return identity.UserStatusResult{}, nil
	}
	result, err := p.adminStatusPort.BanUserWithAdmission(ctx, in, admit)
	p.cancel()
	return result, err
}

type cancelAfterAnonymize struct {
	*anonymizeNative
	cancel func()
}

func (n cancelAfterAnonymize) AnonymizeUserWithAdmission(ctx context.Context, in sessionhttp.AdminUserAnonymizeInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	result, err := n.anonymizeNative.AnonymizeUserWithAdmission(ctx, in, admit)
	n.cancel()
	return result, err
}

type cancelAfterAuditGet struct {
	*auditGetNative
	cancel func()
}

func (n cancelAfterAuditGet) AuditGetWithAdmission(ctx context.Context, in sessionhttp.AuditGetInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditGetResult, error) {
	result, err := n.auditGetNative.AuditGetWithAdmission(ctx, in, admit)
	n.cancel()
	return result, err
}

type cancelAfterLegalHold struct {
	*legalHoldNative
	cancel func()
}

func (n cancelAfterLegalHold) ChangeAuditLegalHoldWithAdmission(ctx context.Context, in sessionhttp.AuditLegalHoldInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditLegalHoldResult, error) {
	result, err := n.legalHoldNative.ChangeAuditLegalHoldWithAdmission(ctx, in, admit)
	n.cancel()
	return result, err
}

type cancelAfterLabel struct {
	*m38LabelOwner
	cancel func()
}

func (p cancelAfterLabel) UpdateCookieLabel(ctx context.Context, in sessionhttp.CookieLabelUpdateRequest, admit func(context.Context, identity.UserID) error) (session.CookieUpdateResult, error) {
	result, err := p.m38LabelOwner.UpdateCookieLabel(ctx, in, admit)
	p.cancel()
	return result, err
}

type cancelAfterSelfRevoke struct {
	*selfRevokeOwner
	cancel func()
}

func (s cancelAfterSelfRevoke) RevokeWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeInput, admit func(context.Context, identity.UserID) error) (sessionhttp.SelfRevokeResult, error) {
	result, err := s.selfRevokeOwner.RevokeWithAdmission(ctx, in, admit)
	s.cancel()
	return result, err
}

// A request cancelled while its owner runs never hides a commit: a bound
// committed result keeps its outcome, and anything else answers 503.
func TestOperationHandlersRefuseContextCancelledDuringOwner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler func(*testing.T, func()) (http.Handler, *http.Request, func() int)
		status  int
		body    string
	}{
		{"admin user ban committed", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			p, _, c := adminStatusFixture(t)
			c.Native = cancelAfterStatus{adminStatusPort: p, cancel: cancel}
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err), adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason","expiresAt":"2026-12-01T00:00:00.123456Z"}`), func() int { return p.calls }
		}, http.StatusOK, `{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"committed","user":{"id":"target-user","tenantID":"tenant-a","status":"banned","version":3},"revocation":{"cascadeID":"AAAAAAAAAAAAAAAAAAAAAQ","generation":1,"authorityVersion":2,"status":"pending","owners":[{"owner":"identity/session","status":"pending"},{"owner":"identity/session/valkey","status":"pending"},{"owner":"identity/impersonation","status":"pending"},{"owner":"identity/apikey","status":"pending"},{"owner":"identity/apikey/valkey","status":"pending"},{"owner":"oauth-server","status":"pending"},{"owner":"oauth-server/device","status":"pending"},{"owner":"oauth-server/oidc","status":"pending"},{"owner":"authorization","status":"pending"},{"owner":"authorization/valkey","status":"pending"},{"owner":"identity/risk","status":"pending"},{"owner":"audit","status":"pending"}],"externalLimitations":[]}}`},
		{"admin user ban without admission", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			p, _, c := adminStatusFixture(t)
			c.Native = cancelAfterStatus{adminStatusPort: p, cancel: cancel, skip: true}
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err), adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason","expiresAt":"2026-12-01T00:00:00.123456Z"}`), func() int { return p.calls }
		}, http.StatusServiceUnavailable, `{"commitOutcome":"none","error":"unavailable"}`},
		{"admin user anonymize", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			n, _, c := anonymizeFixture(t)
			c.Native = cancelAfterAnonymize{anonymizeNative: n, cancel: cancel}
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			return featureHandler(t, f, err), anonymizeRequest(anonymizeBody), func() int { return n.calls }
		}, http.StatusOK, `{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"committed","status":"pending","cascadeID":"AAAAAAAAAAAAAAAAAAAAAQ","generation":"1","userVersion":"9007199254740993","legalHold":true,"legalHoldVersion":"7","retentionPolicyVersion":"18446744073709551615"}`},
		{"audit get", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			n, _, c := auditGetFixture(t)
			c.Native = cancelAfterAuditGet{auditGetNative: n, cancel: cancel}
			op, err := sessionhttp.NewAuditGetOperation(c)
			return descriptorHandler(t, op, err), auditGetRequest("recordID=CaseSensitive_~.-"), func() int { return n.calls }
		}, http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"audit legal hold create", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			_, _, policy := auditPolicyFixture(t)
			n := &legalHoldNative{admissions: 1}
			ops, err := sessionhttp.NewAuditLegalHoldOperations(sessionhttp.AuditLegalHoldConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName, Native: cancelAfterLegalHold{legalHoldNative: n, cancel: cancel}, Rate: &legalHoldRate{}, MaximumDuration: policy.MaximumDuration})
			return firstOperation(t, ops, err), legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", legalHoldCreateBody, true), func() int { return n.calls }
		}, http.StatusOK, `{"holdID":"hold-1","holdVersion":1,"auditID":"AAAAAAAAAAAAAAAAAAAAAQ"}`},
		{"durable last login method read", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			f, o, c, proof := durableMethodConfig(t)
			o.admit = func(ctx context.Context, admit func(context.Context, identity.UserID) error) error {
				err := admit(ctx, "user-a")
				cancel()
				return err
			}
			return durableMethodHandler(t, c, "read"), durableMethodRequest(f, proof, "read"), func() int { return o.calls }
		}, http.StatusServiceUnavailable, `{"error":"unavailable"}`},
		{"cookie label update", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			f, p, c, proof := m38LabelConfig(t)
			c.Native = cancelAfterLabel{m38LabelOwner: p, cancel: cancel}
			return m38LabelHandler(t, c), m38LabelRequest(f, proof, `{"sessionID":"session-a","expectedVersion":1,"deviceLabel":"Laptop"}`), func() int { return p.calls }
		}, http.StatusServiceUnavailable, `{"commandID":"ID","commitOutcome":"committed","error":"unavailable"}`},
		{"self revoke", func(t *testing.T, cancel func()) (http.Handler, *http.Request, func() int) {
			o := &selfRevokeOwner{}
			_, _, config := adminStatusFixture(t)
			op, err := sessionhttp.NewSelfRevokeOperation(sessionhttp.SelfRevokeConfig{Network: config.Network, TrustedOrigins: config.TrustedOrigins, OriginalCookieName: config.OriginalCookieName, Native: cancelAfterSelfRevoke{selfRevokeOwner: o, cancel: cancel}, Rate: &selfRevokeRate{}, MaximumDuration: config.MaximumDuration})
			return descriptorHandler(t, op, err), selfRevokeRequest(), func() int { return o.calls }
		}, http.StatusServiceUnavailable, `{"commandID":"ID","commitOutcome":"committed","recovery":{"commandID":"ID","tenantID":"tenant-a","userID":"user-a","actorID":"user-a","actorKind":"user","operationID":"identity.session.revoke-one","recordID":"session-b"},"error":"unavailable"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h, r, owners := tc.handler(t, cancel)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r.WithContext(ctx))
			body := w.Body.String()
			if tc.name == "self revoke" || tc.name == "cookie label update" {
				body = selfRevokeCommandID.ReplaceAllString(body, `"commandID":"ID"`)
			}
			if w.Code != tc.status || body != tc.body+"\n" || owners() != 1 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d owners=%d cookies=%d body=%q", w.Code, owners(), len(w.Header().Values("Set-Cookie")), w.Body.String())
			}
		})
	}
}

type waitAfterAnonymize struct{ *anonymizeNative }

func (n waitAfterAnonymize) AnonymizeUserWithAdmission(ctx context.Context, in sessionhttp.AdminUserAnonymizeInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	result, err := n.anonymizeNative.AnonymizeUserWithAdmission(ctx, in, admit)
	<-ctx.Done()
	return result, err
}

type waitAfterLegalHold struct{ *legalHoldNative }

func (n waitAfterLegalHold) ChangeAuditLegalHoldWithAdmission(ctx context.Context, in sessionhttp.AuditLegalHoldInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditLegalHoldResult, error) {
	result, err := n.legalHoldNative.ChangeAuditLegalHoldWithAdmission(ctx, in, admit)
	<-ctx.Done()
	return result, err
}

// The handler's own deadline passing after the owner returned, which also
// ends the admitted deadline, still answers its definite outcome: the
// committed result, or an unknown outcome with its command ID.
func TestCommittedResultSurvivesTheHandlerDeadline(t *testing.T) {
	const bound = 20 * time.Millisecond
	for _, tc := range []struct {
		name    string
		handler func(*testing.T) (http.Handler, *http.Request, func() int)
		body    string
		status  int
	}{
		{"admin user anonymize", func(t *testing.T) (http.Handler, *http.Request, func() int) {
			n, _, c := anonymizeFixture(t)
			c.Native, c.MaximumDuration = waitAfterAnonymize{n}, bound
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			return featureHandler(t, f, err), anonymizeRequest(anonymizeBody), func() int { return n.calls }
		}, `{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"committed","status":"pending","cascadeID":"AAAAAAAAAAAAAAAAAAAAAQ","generation":"1","userVersion":"9007199254740993","legalHold":true,"legalHoldVersion":"7","retentionPolicyVersion":"18446744073709551615"}`, http.StatusOK},
		{"audit legal hold create", func(t *testing.T) (http.Handler, *http.Request, func() int) {
			_, _, policy := auditPolicyFixture(t)
			n := &legalHoldNative{admissions: 1}
			ops, err := sessionhttp.NewAuditLegalHoldOperations(sessionhttp.AuditLegalHoldConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName, Native: waitAfterLegalHold{n}, Rate: &legalHoldRate{}, MaximumDuration: bound})
			return firstOperation(t, ops, err), legalHoldRequest(t, "/v1/audit-retention/legal-hold/create", legalHoldCreateBody, true), func() int { return n.calls }
		}, `{"holdID":"hold-1","holdVersion":1,"auditID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, http.StatusOK},
		{"audit retention policy update", func(t *testing.T) (http.Handler, *http.Request, func() int) {
			n, _, c := auditPolicyFixture(t)
			c.Native, c.MaximumDuration = waitAfterPolicy{n}, bound
			op, err := sessionhttp.NewAuditRetentionPolicyUpdateOperation(c)
			return descriptorHandler(t, op, err), auditPolicyRequest(auditPolicyBody), func() int { return n.calls }
		}, `{"policyVersion":9007199254740994,"auditID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, http.StatusOK},
		{"privacy archive hold", func(t *testing.T) (http.Handler, *http.Request, func() int) {
			n, _, c := archiveHoldFixture(t)
			c.Native, c.MaximumDuration = waitAfterArchiveHold{n}, bound
			return archiveHoldOperation(t, c, true).Handler, archiveHoldRequest(archiveHoldBody, true), func() int { return n.calls }
		}, `{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","holdVersion":9007199254740994,"auditID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, http.StatusOK},
		{"admin user ban", func(t *testing.T) (http.Handler, *http.Request, func() int) {
			p, _, c := adminStatusFixture(t)
			c.Native, c.MaximumDuration = waitAfterStatus{p}, bound
			f, err := sessionhttp.NewAdminUserStatusFeature(c)
			return featureHandler(t, f, err), adminStatusRequest(true, `{"userID":"target-user","reason":"policy-reason","expiresAt":"2026-12-01T00:00:00.123456Z"}`), func() int { return p.calls }
		}, `{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"committed","user":{"id":"target-user","tenantID":"tenant-a","status":"banned","version":3},"revocation":{"cascadeID":"AAAAAAAAAAAAAAAAAAAAAQ","generation":1,"authorityVersion":2,"status":"pending","owners":[{"owner":"identity/session","status":"pending"},{"owner":"identity/session/valkey","status":"pending"},{"owner":"identity/impersonation","status":"pending"},{"owner":"identity/apikey","status":"pending"},{"owner":"identity/apikey/valkey","status":"pending"},{"owner":"oauth-server","status":"pending"},{"owner":"oauth-server/device","status":"pending"},{"owner":"oauth-server/oidc","status":"pending"},{"owner":"authorization","status":"pending"},{"owner":"authorization/valkey","status":"pending"},{"owner":"identity/risk","status":"pending"},{"owner":"audit","status":"pending"}],"externalLimitations":[]}}`, http.StatusOK},
		{"admin user anonymize unknown outcome", func(t *testing.T) (http.Handler, *http.Request, func() int) {
			n, _, c := anonymizeFixture(t)
			n.change = func(r *identity.CommandResult) {
				r.Outcome, r.UserAnonymize, r.AuditEventID = identity.CommitOutcomeUnknown, nil, ""
			}
			n.err = identity.UnknownCommitError{CommandID: adminStatusCommand}
			c.Native, c.MaximumDuration = waitAfterAnonymize{n}, bound
			f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
			return featureHandler(t, f, err), anonymizeRequest(anonymizeBody), func() int { return n.calls }
		}, `{"commandID":"AAAAAAAAAAAAAAAAAAAAAQ","commitOutcome":"unknown","error":"unavailable"}`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, r, owners := tc.handler(t)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != tc.body+"\n" || owners() != 1 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf("status=%d owners=%d body=%q", w.Code, owners(), w.Body.String())
			}
		})
	}
}

type waitAfterPolicy struct{ *auditPolicyNative }

func (n waitAfterPolicy) UpdateAuditRetentionPolicyWithAdmission(ctx context.Context, in sessionhttp.AuditRetentionPolicyUpdateInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditRetentionPolicyUpdateResult, error) {
	result, err := n.auditPolicyNative.UpdateAuditRetentionPolicyWithAdmission(ctx, in, admit)
	<-ctx.Done()
	return result, err
}

type waitAfterArchiveHold struct{ *archiveHoldNative }

func (n waitAfterArchiveHold) ChangePrivacyArchiveHoldWithAdmission(ctx context.Context, in sessionhttp.PrivacyArchiveHoldInput, held bool, admit func(context.Context, identity.UserID) error) (sessionhttp.PrivacyArchiveHoldResult, error) {
	result, err := n.archiveHoldNative.ChangePrivacyArchiveHoldWithAdmission(ctx, in, held, admit)
	<-ctx.Done()
	return result, err
}

type waitAfterStatus struct{ *adminStatusPort }

func (p waitAfterStatus) BanUserWithAdmission(ctx context.Context, in sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	result, err := p.adminStatusPort.BanUserWithAdmission(ctx, in, admit)
	<-ctx.Done()
	return result, err
}
