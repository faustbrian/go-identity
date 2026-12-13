package sessionhttp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type selfRevokeSetRate struct{ selfRevokeRate }

func (s *selfRevokeSetRate) AdmitSessionRevokeSetSubject(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID, _ string) (identityhttp.AuthRateResult, error) {
	return s.AdmitSessionRevokeOneSubject(ctx, facts, user)
}

type selfRevokeSetOwner struct {
	input                                                                 sessionhttp.SelfRevokeSetInput
	calls                                                                 int
	fail, noAdmission, corruptRecovery, ignoreAdmission, wrongDisposition bool
	err                                                                   error
}

func (s *selfRevokeSetOwner) RevokeSetWithAdmission(ctx context.Context, in sessionhttp.SelfRevokeSetInput, admit func(context.Context, identity.UserID) error) (session.RevokeSetResult, error) {
	s.calls++
	s.input = in
	if s.err != nil {
		return session.RevokeSetResult{}, s.err
	}
	if !s.noAdmission {
		if err := admit(ctx, "user-a"); err != nil && !s.ignoreAdmission {
			return session.RevokeSetResult{}, err
		}
	}
	out := session.RevokeSetResult{CommandID: in.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, RevokedCount: 2, SubjectVersion: 1, SessionVersion: 2, CurrentSessionRevoked: in.IncludeCurrent,
		Recovery: identity.RecoveryQuery{CommandID: in.CommandID, TenantID: in.TenantID, UserID: "user-a", ActorID: "user-a", ActorKind: "user", OperationID: in.OperationID, RecordID: in.CurrentSessionID}}
	if s.corruptRecovery {
		out.Recovery.RecordID = "other-session"
	}
	if s.wrongDisposition {
		out.CurrentSessionRevoked = !out.CurrentSessionRevoked
	}
	if s.fail {
		out.CommitOutcome = identity.CommitOutcomeUnknown
		out.RevokedCount, out.SubjectVersion, out.SessionVersion, out.CurrentSessionRevoked = 0, 0, 0, false
		return out, identity.UnknownCommitError{CommandID: in.CommandID}
	}
	return out, nil
}

func selfRevokeSetFixture(t *testing.T, all bool, owner *selfRevokeSetOwner, rate *selfRevokeSetRate) identityhttp.OperationDescriptor {
	t.Helper()
	_, _, c := adminStatusFixture(t)
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: c.OriginalCookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	config := sessionhttp.SelfRevokeSetConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: cookie, Native: owner, Rate: rate, MaximumDuration: c.MaximumDuration}
	op, err := sessionhttp.NewSelfRevokeOtherOperation(config)
	if all {
		op, err = sessionhttp.NewSelfRevokeAllOperation(config)
	}
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func selfRevokeSetRequest(all, include bool) *http.Request {
	body := `{"currentSessionID":"session-a"}`
	path := "/v1/session/revoke-other"
	if all {
		path = "/v1/session/revoke-all"
		value := "false"
		if include {
			value = "true"
		}
		body = `{"currentSessionID":"session-a","includeCurrent":` + value + `,"expectedSubjectVersion":"1"}`
	}
	r := adminSessionRevokeRequest(body)
	r.URL.Path, r.RequestURI = path, path
	return r
}

func TestSelfRevokeSetExplicitSelectionAndSourceDisposition(t *testing.T) {
	for _, test := range []struct {
		name         string
		all, include bool
	}{{"other", false, false}, {"all-preserve", true, false}, {"all-include", true, true}} {
		t.Run(test.name, func(t *testing.T) {
			owner, rate := &selfRevokeSetOwner{}, &selfRevokeSetRate{}
			op := selfRevokeSetFixture(t, test.all, owner, rate)
			r := selfRevokeSetRequest(test.all, test.include)
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, r)
			var out struct {
				RevokedCount          uint32 `json:"revokedCount"`
				SubjectVersion        string `json:"subjectVersion"`
				CurrentSessionRevoked bool   `json:"currentSessionRevoked"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.RevokedCount != 2 || out.SubjectVersion != "1" || out.CurrentSessionRevoked != test.include || owner.input.CurrentSessionID != "session-a" || owner.input.IncludeCurrent != test.include || rate.ip != 1 || rate.subject != 1 || owner.calls != 1 {
				t.Fatal("source disposition or bounded result lost", w.Code, w.Body.String())
			}
			cookies := w.Result().Cookies()
			if test.include {
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || cookies[0].MaxAge != -1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteStrictMode {
					t.Fatal("exact selected cookie was not deleted", cookies)
				}
			} else if len(cookies) != 0 {
				t.Fatal("surviving source cookie changed")
			}
			wrong := selfRevokeSetRequest(!test.all, false)
			w = httptest.NewRecorder()
			op.Handler.ServeHTTP(w, wrong)
			if w.Code != 404 || owner.calls != 1 {
				t.Fatal("one explicit selection enabled another route")
			}
		})
	}
}

func TestSelfRevokeSetRejectsAlternateCustodyAndOverrides(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"foreign-origin":   func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"missing-origin":   func(r *http.Request) { r.Header.Del("Origin") },
		"missing-proof":    func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-proof":  func(r *http.Request) { r.Header.Add("X-CSRF-Token", adminStatusToken(2)) },
		"missing-cookie":   func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"bearer":           func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"request-key":      func(r *http.Request) { r.Header.Set("Idempotency-Key", "unused") },
		"query":            func(r *http.Request) { r.URL.RawQuery = "userID=other" },
		"override":         func(r *http.Request) { r.Body = http.NoBody },
	} {
		t.Run(name, func(t *testing.T) {
			owner, rate := &selfRevokeSetOwner{}, &selfRevokeSetRate{}
			op := selfRevokeSetFixture(t, true, owner, rate)
			r := selfRevokeSetRequest(true, true)
			change(r)
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, r)
			if w.Code < 400 || owner.calls != 0 || rate.ip != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatal("wrong custody reached native work", w.Code)
			}
		})
	}
	for _, body := range []string{`{}`, `{"currentSessionID":"session-a","includeCurrent":false}`, `{"currentSessionID":"session-a","includeCurrent":false,"expectedSubjectVersion":1}`, `{"currentSessionID":"session-a","includeCurrent":false,"expectedSubjectVersion":"01"}`, `{"currentSessionID":"session-a","includeCurrent":false,"expectedSubjectVersion":"0"}`, `{"currentSessionID":"session-a","includeCurrent":false,"expectedSubjectVersion":"1","userID":"foreign"}`} {
		owner, rate := &selfRevokeSetOwner{}, &selfRevokeSetRate{}
		op := selfRevokeSetFixture(t, true, owner, rate)
		r := selfRevokeSetRequest(true, false)
		r.Body = io.NopCloser(strings.NewReader(body))
		w := httptest.NewRecorder()
		op.Handler.ServeHTTP(w, r)
		if w.Code != 400 || owner.calls != 0 {
			t.Fatal("invalid set envelope accepted", body, w.Code)
		}
	}
}

func TestSelfRevokeSetAmbiguityAndAdmissionFailClosed(t *testing.T) {
	for _, test := range []struct {
		name        string
		owner       selfRevokeSetOwner
		denySubject bool
		status      int
		recovery    bool
	}{
		{"unknown", selfRevokeSetOwner{fail: true}, false, 503, true},
		{"missing-admission", selfRevokeSetOwner{noAdmission: true}, false, 503, false},
		{"wrong-recovery", selfRevokeSetOwner{corruptRecovery: true}, false, 503, false},
		{"wrong-disposition", selfRevokeSetOwner{wrongDisposition: true}, false, 503, true},
		{"quota-denied", selfRevokeSetOwner{}, true, 429, false},
		{"ignored-quota", selfRevokeSetOwner{ignoreAdmission: true}, true, 429, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner := test.owner
			rate := &selfRevokeSetRate{selfRevokeRate: selfRevokeRate{denySubject: test.denySubject}}
			op := selfRevokeSetFixture(t, true, &owner, rate)
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, selfRevokeSetRequest(true, true))
			var out map[string]json.RawMessage
			if w.Code != test.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || owner.calls != 1 || len(w.Header().Values("Set-Cookie")) != 0 || out["revokedCount"] != nil || out["currentSessionRevoked"] != nil || (out["recovery"] != nil) != test.recovery {
				t.Fatal("unsettled result became success or lost original", w.Code, w.Body.String())
			}
			if test.name == "unknown" && (string(out["commandID"]) != `"`+string(owner.input.CommandID)+`"` || string(out["commitOutcome"]) != `"unknown"`) {
				t.Fatal("original outcome was replaced")
			}
		})
	}
}

func TestSelfRevokeSetNativeCustodyAndFreshnessDenials(t *testing.T) {
	for _, test := range []struct {
		name   string
		err    error
		status int
	}{
		{"inactive original", session.ErrUnauthenticated, 401},
		{"wrong stored synchronizer", session.ErrCSRFDenied, 403},
		{"freshness required", session.ErrFreshnessRequired, 403},
		{"wrong source", identity.ForbiddenError{}, 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner, rate := &selfRevokeSetOwner{err: test.err}, &selfRevokeSetRate{}
			op := selfRevokeSetFixture(t, true, owner, rate)
			w := httptest.NewRecorder()
			op.Handler.ServeHTTP(w, selfRevokeSetRequest(true, true))
			if w.Code != test.status || owner.calls != 1 || rate.ip != 1 || rate.subject != 0 || len(w.Header().Values("Set-Cookie")) != 0 || strings.Contains(w.Body.String(), "revokedCount") {
				t.Fatal("native denial became success or changed transport", w.Code, w.Body.String())
			}
		})
	}
}

func TestSelfRevokeSetCanonicalRouterServesOnlyExplicitOperations(t *testing.T) {
	owner, rate := &selfRevokeSetOwner{}, &selfRevokeSetRate{}
	op := selfRevokeSetFixture(t, false, owner, rate)
	_, _, base := adminStatusFixture(t)
	router, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: base.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Self session revocation", Version: "1"}}, []identityhttp.OperationDescriptor{op}, nil)
	if err != nil || len(document.Operations()) != 1 || owner.calls != 0 {
		t.Fatal("strict-cookie set operation cannot build canonical router", err)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, selfRevokeSetRequest(false, false))
	if w.Code != 200 || owner.calls != 1 {
		t.Fatal("selected canonical operation not usable", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	router.ServeHTTP(w, selfRevokeSetRequest(true, false))
	if w.Code != 404 || owner.calls != 1 {
		t.Fatal("selection broadened another operation", w.Code)
	}
}
