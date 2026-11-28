package impersonationhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/session"
)

const (
	requestReason = "private support request reason"
	requestBody   = `{"targetID":"target-user","reason":"` + requestReason + `","scope":["profile.read","address.read"],"durationSeconds":900,"requiredApprovals":2}`
)

type requestPort struct {
	t                  testing.TB
	input              impersonationpg.KeyedRequestInput
	csrf               string
	calls              int
	admissionCalls     int
	actor              identity.UserID
	outcome            identity.CommitOutcome
	err                error
	ignoreAdmissionErr bool
	changeReceipt      func(*identity.CommandResult)
}

func (p *requestPort) RequestWithAdmission(ctx context.Context, input impersonationpg.KeyedRequestInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	p.t.Helper()
	if deadline, bounded := ctx.Deadline(); !bounded || time.Until(deadline) > time.Second {
		p.t.Error("native Request lacks its selected deadline")
	}
	p.calls++
	p.input = input
	csrf, err := input.Authentication.CSRF.Reveal()
	p.csrf = csrf
	if err != nil || csrf != startToken(2) {
		return identity.CommandResult{}, session.ErrCSRFDenied
	}
	if admit == nil {
		p.t.Fatal("transport omitted native Request admission")
	}
	for range p.admissionCalls {
		if err := admit(ctx, p.actor); err != nil && !p.ignoreAdmissionErr {
			return identity.CommandResult{}, err
		}
	}
	operation := identity.FeatureOperation{
		Owner: "identity/impersonation", OperationID: "identity.impersonation.request",
		SchemaID: "impersonation-request", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
	}
	result := identity.CommandResult{
		Binding: identity.CommandBinding{
			CommandID: startCommandID, TenantID: "tenant-a", UserID: "target-user",
			ActorID: "request-admin", ActorKind: authorization.SubjectUser,
			OperationID: operation.OperationID, PolicyID: "impersonation-policy", PolicyVersion: 1,
			SchemaID: operation.SchemaID, SchemaVersion: 1,
			CorrelationID: startCommandID, RecordID: startCommandID,
		},
		Outcome: p.outcome, Feature: &identity.FeatureReceipt{Operation: operation},
	}
	if p.outcome == identity.CommitOutcomeCommitted {
		result.AuditEventID = "request-audit"
		result.Feature.AfterVersion = 1
	}
	if p.outcome == identity.CommitOutcomeInProgress {
		result.RetryAfter = time.Second
	}
	if err := result.Validate(); err != nil {
		p.t.Fatal("invalid native Request receipt fixture", err)
	}
	if p.changeReceipt != nil {
		p.changeReceipt(&result)
	}
	return result, p.err
}

type requestRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (r *requestRate) Configured() bool { return r != nil && r.configured }

func (r *requestRate) AdmitImpersonationRequest(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.actor = facts, actor
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, errors.New("private unbounded quota diagnostic")
	}
	return r.retry, r.err
}

func requestFixture(t testing.TB) (*requestPort, *requestRate) {
	t.Helper()
	return &requestPort{t: t, admissionCalls: 1, actor: "request-admin", outcome: identity.CommitOutcomeCommitted}, &requestRate{configured: true}
}

func requestConfig(p *requestPort, rate *requestRate) impersonationhttp.RequestConfig {
	start := startConfig(nil)
	return impersonationhttp.RequestConfig{
		Network: start.Network, TrustedOrigins: start.TrustedOrigins, OriginalCookieName: start.OriginalCookieName,
		Native: p, Rate: rate, MaximumDuration: start.MaximumDuration,
	}
}

func requestHandler(t testing.TB, p *requestPort, rate *requestRate, required int) http.Handler {
	t.Helper()
	feature, err := impersonationhttp.NewRequestFeature(requestConfig(p, rate), required)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func requestHTTP(body string) *http.Request {
	r := startRequest(body)
	r.URL.Path = "/v1/impersonation/request"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func serveRequest(t testing.TB, handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("Request omitted private-response protections")
	}
	if len(w.Header().Values("Set-Cookie")) != 0 {
		t.Error("Request issued or changed browser credentials")
	}
	for _, secret := range []string{requestReason, startKey, startToken(2), startToken(3), "imp1." + startToken(4), startToken(5), "private backend diagnostic", "private unbounded quota diagnostic"} {
		if strings.Contains(w.Body.String()+w.Header().Get("Location"), secret) {
			t.Error("Request disclosed private intent, credentials, retry key, or backend details")
		}
	}
	return w
}

func TestRequestPreservesKeyedOriginalIntentAndNativeAdmission(t *testing.T) {
	for _, required := range []int{1, 2, 32} {
		for _, seconds := range []int{1, 900} {
			t.Run(strconv.Itoa(required)+"-"+strconv.Itoa(seconds), func(t *testing.T) {
				p, rate := requestFixture(t)
				h := requestHandler(t, p, rate, required)
				body := strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":`+strconv.Itoa(required), 1)
				body = strings.Replace(body, `"durationSeconds":900`, `"durationSeconds":`+strconv.Itoa(seconds), 1)
				for _, key := range []string{"x", startKey, strings.Repeat("x", 256)} {
					for attempt := range 2 {
						wireBody := body
						if attempt == 1 {
							wireBody = strings.Replace(body, `["profile.read","address.read"]`, `["address.read","profile.read"]`, 1)
						}
						r := requestHTTP(wireBody)
						r.Header.Set("Idempotency-Key", key)
						w := serveRequest(t, h, r)
						assertPendingRequest(t, w, required)
						if p.csrf != startToken(2) || p.input.Authentication.Bearer.Token() != startToken(3) || p.input.Authentication.Tenant != "tenant-a" ||
							p.input.Target != "target-user" || p.input.Reason.StorageText() != requestReason || p.input.Duration != time.Duration(seconds)*time.Second ||
							p.input.RequiredApprovals != required || p.input.Network != "198.51.100.7" || !reflect.DeepEqual(p.input.Scope.Permissions(), []string{"address.read", "profile.read"}) {
							t.Fatal("Request substituted original custody, exact intent, or canonical scope")
						}
						want, err := identity.NewIdempotencyKey([]byte(key))
						if err != nil {
							t.Fatal(err)
						}
						authority := [32]byte{1}
						gotDigest, gotErr := p.input.Key.Digest(authority)
						wantDigest, _ := want.Digest(authority)
						if gotErr != nil || gotDigest != wantDigest {
							t.Fatal("Request changed its opaque retry key")
						}
					}
				}
				if p.calls != 6 || rate.calls != 6 || rate.actor != "request-admin" || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
					t.Fatal("Request cached native replay or bypassed shared authenticated-actor admission")
				}
			})
		}
	}
}

func TestRequestRejectsMalformedClosedIntentBeforeNative(t *testing.T) {
	for _, body := range []string{
		"", `null`, `[]`, `{}`, requestBody + `{}`,
		strings.Replace(requestBody, `"targetID":"target-user"`, `"targetID":""`, 1),
		strings.Replace(requestBody, `"targetID":"target-user"`, `"targetID":"target user"`, 1),
		strings.Replace(requestBody, `"targetID"`, `"targetId"`, 1),
		strings.Replace(requestBody, `"reason":"`+requestReason+`"`, `"reason":" "`, 1),
		strings.Replace(requestBody, `"reason":"`+requestReason+`"`, `"reason":null`, 1),
		strings.Replace(requestBody, `"scope":["profile.read","address.read"]`, `"scope":[]`, 1),
		strings.Replace(requestBody, `"scope":["profile.read","address.read"]`, `"scope":["profile.read","profile.read"]`, 1),
		strings.Replace(requestBody, `"scope":["profile.read","address.read"]`, `"scope":["profile read"]`, 1),
		strings.Replace(requestBody, `"scope":["profile.read","address.read"]`, `"scope":{"permission":"profile.read"}`, 1),
		strings.Replace(requestBody, `"durationSeconds":900`, `"durationSeconds":0`, 1),
		strings.Replace(requestBody, `"durationSeconds":900`, `"durationSeconds":901`, 1),
		strings.Replace(requestBody, `"durationSeconds":900`, `"durationSeconds":1.0`, 1),
		strings.Replace(requestBody, `"durationSeconds":900`, `"durationSeconds":1e2`, 1),
		strings.Replace(requestBody, `"durationSeconds":900`, `"durationSeconds":"900"`, 1),
		strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":1`, 1),
		strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":33`, 1),
		strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":2.0`, 1),
		strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":2,"requiredApprovals":2`, 1),
		strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":2,"actorID":"other"`, 1),
		strings.Replace(requestBody, `"requiredApprovals":2`, `"requiredApprovals":2,"csrf_token":"body-token"`, 1),
	} {
		t.Run(body, func(t *testing.T) {
			p, rate := requestFixture(t)
			w := serveRequest(t, requestHandler(t, p, rate, 2), requestHTTP(body))
			if w.Code != http.StatusBadRequest || p.calls != 0 || rate.calls != 0 {
				t.Fatalf("malformed Request reached native or quota: status=%d native=%d quota=%d", w.Code, p.calls, rate.calls)
			}
		})
	}
}

func TestRequestRejectsAlternateChannelsAndAmbiguousOriginalCustody(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"query":          func(r *http.Request) { r.URL.RawQuery = "targetID=other" },
		"empty-query":    func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":        func(r *http.Request) { r.Trailer = http.Header{"X-CSRF-Token": {startToken(2)}} },
		"missing-key":    func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key":  func(r *http.Request) { r.Header.Add("Idempotency-Key", startKey) },
		"blank-key":      func(r *http.Request) { r.Header.Set("Idempotency-Key", " ") },
		"missing-cookie": func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: startToken(3)})
		},
		"missing-origin":   func(r *http.Request) { r.Header.Del("Origin") },
		"foreign-origin":   func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"duplicate-origin": func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") },
		"missing-csrf":     func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"duplicate-csrf":   func(r *http.Request) { r.Header.Add("X-CSRF-Token", startToken(2)) },
		"malformed-csrf":   func(r *http.Request) { r.Header.Set("X-CSRF-Token", "not-a-token") },
		"wrong-host":       func(r *http.Request) { r.Host = "other.example" },
		"insecure":         func(r *http.Request) { r.TLS = nil },
		"child-only": func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCookieName, Value: "imp1." + startToken(4)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, rate := requestFixture(t)
			r := requestHTTP(requestBody)
			change(r)
			w := serveRequest(t, requestHandler(t, p, rate, 2), r)
			if w.Code < 400 || p.calls != 0 || rate.calls != 0 {
				t.Fatal("alternate intent or ambiguous original custody reached native Request")
			}
		})
	}
	for _, csrf := range []string{startToken(2), startToken(5)} {
		p, rate := requestFixture(t)
		r := requestHTTP(requestBody)
		r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCookieName, Value: "imp1." + startToken(4)})
		r.AddCookie(&http.Cookie{Name: impersonationhttp.ChildCSRFCookieName, Value: startToken(5)})
		r.Header.Set("X-CSRF-Token", csrf)
		w := serveRequest(t, requestHandler(t, p, rate, 2), r)
		if csrf == startToken(2) {
			assertPendingRequest(t, w, 2)
		} else if w.Code != http.StatusForbidden || rate.calls != 0 {
			t.Fatal("child synchronizer replaced original stored CSRF")
		}
	}
}

func TestRequestRequiresConfiguredOwnersAndApprovalProfile(t *testing.T) {
	for _, required := range []int{0, 33} {
		p, rate := requestFixture(t)
		if _, err := impersonationhttp.NewRequestFeature(requestConfig(p, rate), required); err == nil {
			t.Fatal("Request selected an invalid approval profile")
		}
	}
	for _, missing := range []string{"native", "rate", "unconfigured-rate"} {
		p, rate := requestFixture(t)
		config := requestConfig(p, rate)
		switch missing {
		case "native":
			config.Native = (*requestPort)(nil)
		case "rate":
			config.Rate = (*requestRate)(nil)
		case "unconfigured-rate":
			rate.configured = false
		}
		if _, err := impersonationhttp.NewRequestFeature(config, 2); err == nil {
			t.Fatal("Request selected an absent native or shared quota owner", missing)
		}
	}
}

func FuzzRequestClosedBody(f *testing.F) {
	for _, body := range []string{requestBody, `{}`, requestBody + `{}`, strings.Replace(requestBody, `"durationSeconds":900`, `"durationSeconds":900.0`, 1)} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 1025 {
			return
		}
		p, rate := requestFixture(t)
		w := serveRequest(t, requestHandler(t, p, rate, 2), requestHTTP(body))
		if p.calls == 0 {
			if w.Code == http.StatusOK || rate.calls != 0 {
				t.Fatal("rejected Request body reported success or charged quota")
			}
			return
		}
		var fields map[string]json.RawMessage
		var target, reason string
		var permissions []string
		var seconds, required int
		if json.Unmarshal([]byte(body), &fields) != nil || len(fields) != 5 ||
			json.Unmarshal(fields["targetID"], &target) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
			json.Unmarshal(fields["scope"], &permissions) != nil || json.Unmarshal(fields["durationSeconds"], &seconds) != nil ||
			json.Unmarshal(fields["requiredApprovals"], &required) != nil || required != 2 || seconds < 1 || seconds > 900 ||
			target != string(p.input.Target) || reason != p.input.Reason.StorageText() || p.input.Duration != time.Duration(seconds)*time.Second ||
			p.calls != 1 || rate.calls != 1 {
			t.Fatal("invalid or changed closed Request intent reached native")
		}
	})
}

func assertPendingRequest(t testing.TB, response *httptest.ResponseRecorder, required int) {
	t.Helper()
	var out struct {
		Outcome   string `json:"commitOutcome"`
		CommandID string `json:"commandID"`
		Grant     struct {
			GrantID           string `json:"grantID"`
			Status            string `json:"status"`
			Version           uint64 `json:"version"`
			RequiredApprovals int    `json:"requiredApprovals"`
		} `json:"grant"`
	}
	var fields map[string]json.RawMessage
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &out) != nil || json.Unmarshal(response.Body.Bytes(), &fields) != nil || len(fields) != 3 ||
		out.Outcome != "committed" || out.CommandID != startCommandID || out.Grant.GrantID != startCommandID || out.Grant.Status != "pending_approval" || out.Grant.Version != 1 || out.Grant.RequiredApprovals != required {
		t.Fatal("Request did not return only the exact committed pending grant", response.Code, response.Body.String())
	}
}
