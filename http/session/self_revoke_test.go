package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
)

type selfRevokeRate struct {
	ip, subject         int
	denyIP, denySubject bool
}

func (*selfRevokeRate) Configured() bool { return true }
func (s *selfRevokeRate) AdmitInspectionIP(context.Context, identityhttp.NetworkFacts, string) (identityhttp.AuthRateResult, error) {
	s.ip++
	if s.denyIP {
		return identityhttp.AuthRateResult{RetryAfter: time.Minute}, identityhttp.ErrRateLimited
	}
	return identityhttp.AuthRateResult{Allowed: true}, nil
}
func (s *selfRevokeRate) AdmitSessionRevokeOneSubject(context.Context, identityhttp.NetworkFacts, identity.UserID) (identityhttp.AuthRateResult, error) {
	s.subject++
	if s.denySubject {
		return identityhttp.AuthRateResult{RetryAfter: time.Minute}, identityhttp.ErrRateLimited
	}
	return identityhttp.AuthRateResult{Allowed: true}, nil
}

type selfRevokeOwner struct {
	calls           int
	input           sessionhttp.SelfRevokeInput
	fail            bool
	noop            bool
	noAdmission     bool
	doubleAdmission bool
}

func (s *selfRevokeOwner) RevokeWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeInput, admit func(context.Context, identity.UserID) error) (sessionhttp.SelfRevokeResult, error) {
	s.calls++
	s.input = in
	if s.noAdmission {
		return sessionhttp.SelfRevokeResult{AlreadyRevoked: true}, nil
	}
	if err := admit(ctx, "user-a"); err != nil {
		return sessionhttp.SelfRevokeResult{}, err
	}
	if s.doubleAdmission {
		if err := admit(ctx, "user-a"); err != nil {
			return sessionhttp.SelfRevokeResult{}, err
		}
	}
	if s.noop {
		return sessionhttp.SelfRevokeResult{AlreadyRevoked: true}, nil
	}
	if s.fail {
		return sessionhttp.SelfRevokeResult{CommandID: in.CommandID, CommitOutcome: identity.CommitOutcomeUnknown, Recovery: identity.RecoveryQuery{CommandID: in.CommandID, TenantID: in.TenantID, UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: "identity.session.revoke-one", RecordID: in.SessionID}}, identityhttp.ErrUnavailable
	}
	return sessionhttp.SelfRevokeResult{Revoked: true, CommandID: in.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, Recovery: identity.RecoveryQuery{CommandID: in.CommandID, TenantID: in.TenantID, UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: "identity.session.revoke-one", RecordID: in.SessionID}}, nil
}

func selfRevokeFixture(t *testing.T, owner *selfRevokeOwner, rate *selfRevokeRate) http.Handler {
	t.Helper()
	_, _, config := adminStatusFixture(t)
	op, err := sessionhttp.NewSelfRevokeOperation(sessionhttp.SelfRevokeConfig{Network: config.Network, TrustedOrigins: config.TrustedOrigins, OriginalCookieName: config.OriginalCookieName, Native: owner, Rate: rate, MaximumDuration: config.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	return op.Handler
}
func selfRevokeRequest() *http.Request {
	r := adminSessionRevokeRequest(`{"sessionID":"session-b","expectedVersion":"1"}`)
	r.URL.Path = "/v1/session/revoke-one"
	r.RequestURI = r.URL.RequestURI()
	return r
}
func TestSelfRevokeRejectsAlternateCustodyBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"foreign-origin":   func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"referer-only":     func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") },
		"missing-proof":    func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-proof":  func(r *http.Request) { r.Header.Add("X-CSRF-Token", adminStatusToken(2)) },
		"missing-cookie":   func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"bearer":           func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"request-key":      func(r *http.Request) { r.Header.Set("Idempotency-Key", "unused") },
		"query":            func(r *http.Request) { r.URL.RawQuery = "userID=other" },
		"trailer":          func(r *http.Request) { r.Trailer = http.Header{"X-CSRF-Token": []string{adminStatusToken(2)}} },
		"non-https":        func(r *http.Request) { r.TLS = nil },
		"escaped-path":     func(r *http.Request) { r.URL.RawPath = "/v1/session/revoke-%6fne" },
		"wrong-method":     func(r *http.Request) { r.Method = http.MethodGet },
	} {
		t.Run(name, func(t *testing.T) {
			owner, rate := &selfRevokeOwner{}, &selfRevokeRate{}
			handler := selfRevokeFixture(t, owner, rate)
			r := selfRevokeRequest()
			change(r)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code < 400 || owner.calls != 0 || rate.ip != 0 || rate.subject != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("alternate custody reached native work", w.Code)
			}
		})
	}
}
func TestSelfRevokeSecretQuotaAndAlreadyRevokedAdmission(t *testing.T) {
	for _, test := range []struct {
		name                       string
		owner                      selfRevokeOwner
		rate                       selfRevokeRate
		status, calls, ip, subject int
	}{
		{"ip denied", selfRevokeOwner{}, selfRevokeRate{denyIP: true}, 429, 0, 1, 0},
		{"subject denied", selfRevokeOwner{}, selfRevokeRate{denySubject: true}, 429, 1, 1, 1},
		{"already revoked", selfRevokeOwner{noop: true}, selfRevokeRate{}, 200, 1, 1, 1},
		{"missing subject admission", selfRevokeOwner{noAdmission: true}, selfRevokeRate{}, 503, 1, 1, 0},
		{"repeated subject admission", selfRevokeOwner{doubleAdmission: true}, selfRevokeRate{}, 503, 1, 1, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner, rate := test.owner, test.rate
			handler := selfRevokeFixture(t, &owner, &rate)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, selfRevokeRequest())
			if w.Code != test.status || owner.calls != test.calls || rate.ip != test.ip || rate.subject != test.subject {
				t.Fatal("secret quota or subject admission changed", w.Code, owner.calls, rate.ip, rate.subject)
			}
			if test.status == 200 {
				var result map[string]json.RawMessage
				if json.Unmarshal(w.Body.Bytes(), &result) != nil || string(result["disposition"]) != `"already-revoked"` || result["commandID"] != nil || result["recovery"] != nil {
					t.Fatal("already revoked no-op minted a command")
				}
			}
		})
	}
}
func TestSelfRevokeUnknownRetainsOriginalWithoutRetry(t *testing.T) {
	owner, rate := &selfRevokeOwner{fail: true}, &selfRevokeRate{}
	handler := selfRevokeFixture(t, owner, rate)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, selfRevokeRequest())
	var result struct {
		CommandID     identity.CommandID           `json:"commandID"`
		CommitOutcome string                       `json:"commitOutcome"`
		Recovery      *sessionhttp.SignOutRecovery `json:"recovery"`
		Disposition   string                       `json:"disposition"`
	}
	if w.Code != 503 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.CommandID == "" || result.CommandID != owner.input.CommandID || result.Recovery == nil || result.Recovery.CommandID != result.CommandID || result.Recovery.RecordID != "session-b" || result.CommitOutcome != "unknown" || result.Disposition != "" || owner.calls != 1 || rate.ip != 1 || rate.subject != 1 || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("unknown native outcome lost original recovery or retried")
	}
}
func TestSelfRevokeStrictEnvelopeAndNoCookieMutation(t *testing.T) {
	for _, body := range []string{`{"sessionID":"session-b","expectedVersion":"1"}`, `{"sessionID":"session-b"}`, `{"sessionID":"session-b","expectedVersion":"0"}`, `{"sessionID":"session-b","expectedVersion":"1","userID":"foreign"}`, `{"sessionID":"session-b","expectedVersion":1}`, `{"sessionID":"session-b","expectedVersion":"01"}`, `{"sessionID":"session-b","expectedVersion":"18446744073709551615"}`} {
		t.Run(body, func(t *testing.T) {
			_, _, config := adminStatusFixture(t)
			owner, rate := &selfRevokeOwner{}, &selfRevokeRate{}
			op, err := sessionhttp.NewSelfRevokeOperation(sessionhttp.SelfRevokeConfig{Network: config.Network, TrustedOrigins: config.TrustedOrigins, OriginalCookieName: config.OriginalCookieName, Native: owner, Rate: rate, MaximumDuration: config.MaximumDuration})
			if err != nil {
				t.Fatal(err)
			}
			r := adminSessionRevokeRequest(body)
			r.URL.Path = "/v1/session/revoke-one"
			r.RequestURI = r.URL.RequestURI()
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, r)
			valid := strings.Contains(body, `"expectedVersion":"1"`) && !strings.Contains(body, "userID")
			if valid {
				if w.Code != 200 || owner.calls != 1 || rate.ip != 1 || rate.subject != 1 || owner.input.SessionID != "session-b" || owner.input.ExpectedVersion != 1 {
					t.Fatal("valid retained target lost", w.Code)
				}
			} else if w.Code != 400 || owner.calls != 0 || rate.ip != 0 {
				t.Fatal("invalid envelope reached owner", w.Code)
			}
			var result map[string]json.RawMessage
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response violated private no-cookie contract")
			}
		})
	}
}
