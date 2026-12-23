package phonehttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// Native Send is the deliberate boundary: these tests exercise HTTP custody,
// admission and neutral publication, not native issuance or suppression effects.
type signupSendNative struct {
	send func(context.Context, otp.SendRequest) (otp.SendResult, error)
}

func (n *signupSendNative) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	return n.send(ctx, r)
}

type signupSendBudget struct {
	ratelimit.StrictBackend
	requests []ratelimit.Request
	events   *[]string
	phase    int
	mode     string
	before   func(context.Context, int)
}

func (*signupSendBudget) Name() string { return "phone-signup-send-http" }
func (b *signupSendBudget) AdmitStrict(ctx context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded delivery budget")
	}
	b.requests = append(b.requests, r)
	*b.events = append(*b.events, r.Policy.ID())
	phase := len(b.requests)
	if b.before != nil {
		b.before(ctx, phase)
	}
	if phase == b.phase {
		switch b.mode {
		case "panic":
			panic("private-budget-diagnostic")
		case "unknown":
			return ratelimit.Decision{}, ratelimit.UnknownOutcome(nil)
		case "error":
			return ratelimit.Decision{}, ratelimit.ErrUnavailable
		case "limited":
			return ratelimit.Decision{Allowed: false, Remaining: 0, Limit: r.Policy.Limit(), Reset: r.Now.Add(r.Policy.Period()), Reason: ratelimit.ReasonLimited, RetryAfter: 2500 * time.Millisecond}, ratelimit.ErrRejected
		}
	}
	return ratelimit.Decision{Allowed: true, Remaining: r.Policy.Limit() - r.Cost, Limit: r.Policy.Limit(), Reset: r.Now.Add(r.Policy.Period()), Reason: ratelimit.ReasonAllowed}, ctx.Err()
}

func signupSendHandlerFixture(t *testing.T) (signupSendHandlerConfig, *http.Request, *signupSendNative, *signupSendBudget, *[]string) {
	t.Helper()
	decode, r := signupVerifyFixture(t)
	r.URL.Path = "/v1/phone/send-verification"
	r.RequestURI = r.URL.RequestURI()
	setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"0401234567"}`)
	r.Header.Set("Idempotency-Key", "original-signup-send")
	numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 64, AllowNational: true, DefaultRegion: "FI"})
	if err != nil {
		t.Fatal(err)
	}
	events := new([]string)
	budget := &signupSendBudget{events: events}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: budget, Namespace: "phone-signup-send-http", IdentifierKey: [32]byte{9}, Now: decode.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	native := &signupSendNative{send: func(ctx context.Context, request otp.SendRequest) (otp.SendResult, error) {
		*events = append(*events, "send")
		if _, ok := ctx.Deadline(); !ok {
			t.Error("native Send context is unbounded")
		}
		if request.Validate() != nil || request.TenantID != "tenant-a" || request.UserID != "" || request.Caller.PolicyRevision != 9 || request.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount || request.Caller.Request.Subject.ID != "phone-signup-ingress" || request.Caller.Request.Action != "identity.phone.send-verification" || request.Caller.Request.Resource.Type != "identity.request-admission" || request.Caller.Request.Resource.ID != "identity.phone.send-verification" {
			t.Error("native Send received substituted subject or caller")
		}
		kind, id, cookie, err := request.Flow.Bindings()
		if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction || id != "AQEBAQEBAQEBAQEBAQEBAQ" || cookie.Token() != strings.Repeat("A", 43) {
			t.Error("native Send lost original flow cookie custody")
		}
		key, _ := identity.NewIdempotencyKey([]byte("original-signup-send"))
		expectedDigest, expectedErr := key.Digest([32]byte{13})
		actualDigest, actualErr := request.IdempotencyKey.Digest([32]byte{13})
		if expectedErr != nil || actualErr != nil || expectedDigest != actualDigest {
			t.Error("native Send lost the original retry-key bytes")
		}
		if request.Destination.Value() != "+358401234567" || request.Purpose != otp.PurposePhoneVerification || request.Channel != otp.ChannelSMS || request.TargetID != "identity.phone.verify" || request.Network != "198.51.100.7" || request.Device == "" {
			t.Error("native Send lost canonical input or trusted request bindings")
		}
		return otp.SendResult{CommandID: "AgICAgICAgICAgICAgICAg", Outcome: identity.CommitOutcomeCommitted}, nil
	}}
	c := signupSendHandlerConfig{signupVerifyDecodeConfig: decode, Service: native, NumberPolicy: numbers, DeliveryRate: rate, ActorID: "phone-signup-ingress", PolicyRevision: 9, MaximumDuration: time.Second}
	return c, r, native, budget, events
}

func setSignupSendBody(r *http.Request, wire string) {
	r.Body = body(wire)
	r.ContentLength = int64(len(wire))
	r.GetBody = nil
}

func serveSignupSend(t *testing.T, c signupSendHandlerConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := newSignupSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertSignupSendResponse(t *testing.T, w *httptest.ResponseRecorder, status int, accepted bool, commit, command, code string) {
	t.Helper()
	if w.Code != status || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unsafe signup Send response: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	want := map[string]any{"accepted": accepted, "commitOutcome": commit}
	if command != "" {
		want["commandID"] = command
	}
	if code != "" {
		want["error"] = code
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("unsafe signup Send projection: %s", w.Body.String())
	}
}

func TestSignupSendHandlerAdmitsAnonymousDeliveryThenOneNativeSend(t *testing.T) {
	c, r, _, budget, events := signupSendHandlerFixture(t)
	w := serveSignupSend(t, c, r)
	assertSignupSendResponse(t, w, 202, true, "committed", "AgICAgICAgICAgICAgICAg", "")
	if !reflect.DeepEqual(*events, []string{"identity-http-delivery-ip", "identity-http-delivery-identifier", "send"}) || len(budget.requests) != 2 || budget.requests[0].Policy.Capacity() != 10 || budget.requests[1].Policy.Capacity() != 5 || budget.requests[0].Policy.Period() != time.Hour || budget.requests[1].Policy.Period() != time.Hour {
		t.Fatalf("wrong anonymous delivery budget or ordering: %v", *events)
	}
	for _, request := range budget.requests {
		if strings.Contains(request.Key.String(), "+358401234567") || strings.Contains(request.Key.String(), "0401234567") {
			t.Fatal("budget key disclosed a phone number")
		}
	}
}

func TestSignupSendHandlerRetainsNeutralSuppressedAndIssuedAcceptance(t *testing.T) {
	var original string
	for _, mode := range []string{"issued", "suppressed"} {
		t.Run(mode, func(t *testing.T) {
			c, r, _, _, _ := signupSendHandlerFixture(t)
			w := serveSignupSend(t, c, r)
			assertSignupSendResponse(t, w, 202, true, "committed", "AgICAgICAgICAgICAgICAg", "")
			if original != "" && original != w.Body.String() {
				t.Fatal("neutral native acceptance disclosed issuance status")
			}
			original = w.Body.String()
		})
	}
}

func TestSignupSendHandlerNormalizesOnlyAfterIPAdmission(t *testing.T) {
	c, r, _, budget, events := signupSendHandlerFixture(t)
	setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"not-a-number"}`)
	w := serveSignupSend(t, c, r)
	assertSignupSendResponse(t, w, 400, false, "none", "", "invalid_request")
	if len(budget.requests) != 1 || !reflect.DeepEqual(*events, []string{"identity-http-delivery-ip"}) {
		t.Fatal("invalid number escaped IP admission or reached destination/native work")
	}
}

func TestSignupSendHandlerRejectsAlternateAuthorityAndNonClosedBodies(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"user": func(r *http.Request) {
			setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"0401234567","userID":"replacement"}`)
		},
		"proof": func(r *http.Request) {
			setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"0401234567","proofID":"AgICAgICAgICAgICAgICAg"}`)
		},
		"body-key": func(r *http.Request) {
			setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"0401234567","idempotencyKey":"other"}`)
		},
		"duplicate": func(r *http.Request) {
			setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"0401234567","number":"0409876543"}`)
		},
		"null":          func(r *http.Request) { setSignupSendBody(r, `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":null}`) },
		"missing-key":   func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"duplicate-key": func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") },
		"bearer":        func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") },
		"query":         func(r *http.Request) { r.URL.RawQuery = "Idempotency-Key=other" },
		"trailer":       func(r *http.Request) { r.Trailer = http.Header{"Number": []string{"other"}} },
		"missing-flow":  func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_session="+strings.Repeat("A", 43)) },
		"duplicate-flow": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("B", 43)})
		},
		"unsigned-device": func(r *http.Request) {
			r.Header.Set("Cookie", "__Host-identity_flow="+strings.Repeat("A", 43)+"; __Host-identity_device="+strings.Repeat("B", 43))
		},
		"http": func(r *http.Request) { r.TLS = nil },
	} {
		t.Run(name, func(t *testing.T) {
			c, r, _, budget, events := signupSendHandlerFixture(t)
			mutate(r)
			w := serveSignupSend(t, c, r)
			assertSignupSendResponse(t, w, 400, false, "none", "", "invalid_request")
			if len(budget.requests) != 0 || len(*events) != 0 {
				t.Fatal("invalid transport reached rate/native work")
			}
		})
	}
}

func TestSignupSendHandlerDeniesCrossOriginBeforeAdmission(t *testing.T) {
	for _, origin := range []string{"", "https://other.example", "http://tenant.example", "https://tenant.example/"} {
		c, r, _, budget, _ := signupSendHandlerFixture(t)
		r.Header.Set("Origin", origin)
		w := serveSignupSend(t, c, r)
		assertSignupSendResponse(t, w, 403, false, "none", "", "origin_denied")
		if len(budget.requests) != 0 {
			t.Fatal("untrusted Origin reached admission")
		}
	}
}

func TestSignupSendHandlerFailsClosedAtEachDeliveryBudget(t *testing.T) {
	for _, phase := range []int{1, 2} {
		for _, mode := range []string{"limited", "error", "unknown", "panic"} {
			t.Run(string(rune('0'+phase))+"-"+mode, func(t *testing.T) {
				c, r, _, budget, events := signupSendHandlerFixture(t)
				budget.phase, budget.mode = phase, mode
				w := serveSignupSend(t, c, r)
				status, code := 503, "unavailable"
				if mode == "limited" {
					status, code = 429, "rate_limited"
				}
				assertSignupSendResponse(t, w, status, false, "none", "", code)
				if len(budget.requests) != phase || len(*events) != phase {
					t.Fatal("budget failure retried or reached native Send")
				}
				if mode == "limited" && w.Header().Get("Retry-After") != "3" {
					t.Fatal("known denial lost bounded retry")
				}
			})
		}
	}
}

func TestSignupSendHandlerPreservesNativeUnknownAndDenialWithoutRetry(t *testing.T) {
	for name, result := range map[string]otp.SendResult{
		"unknown":           {CommandID: "AgICAgICAgICAgICAgICAg", Outcome: identity.CommitOutcomeUnknown},
		"denied":            {},
		"conflict":          {Outcome: identity.CommitOutcomeConflict},
		"not-committed":     {CommandID: "AgICAgICAgICAgICAgICAg", Outcome: identity.CommitOutcomeNotCommitted},
		"in-progress":       {CommandID: "AgICAgICAgICAgICAgICAg", Outcome: identity.CommitOutcomeInProgress, RetryAfter: 2500 * time.Millisecond},
		"malformed-command": {CommandID: "private-native-command", Outcome: identity.CommitOutcomeCommitted},
	} {
		t.Run(name, func(t *testing.T) {
			c, r, native, _, events := signupSendHandlerFixture(t)
			native.send = func(context.Context, otp.SendRequest) (otp.SendResult, error) {
				*events = append(*events, "send")
				if name == "denied" {
					return result, identity.ForbiddenError{}
				}
				if name == "conflict" {
					return result, identity.ConflictError{}
				}
				if name == "unknown" {
					return result, errors.New("private-native-diagnostic")
				}
				return result, nil
			}
			w := serveSignupSend(t, c, r)
			status, code, commit, command := 503, "unavailable", "unknown", ""
			switch name {
			case "unknown":
				command = string(result.CommandID)
			case "denied":
				status, code, commit = 403, "denied", "none"
			case "conflict":
				status, code, commit = 409, "conflict", "conflict"
			case "not-committed":
				commit, command = "not_committed", string(result.CommandID)
			case "in-progress":
				status, code, commit, command = 409, "in_progress", "in_progress", string(result.CommandID)
			}
			assertSignupSendResponse(t, w, status, false, commit, command, code)
			if len(*events) != 3 {
				t.Fatal("native failure retried Send")
			}
		})
	}
}

func TestSignupSendHandlerRequiresCompleteFrozenConfiguration(t *testing.T) {
	for name, mutate := range map[string]func(*signupSendHandlerConfig){
		"service":  func(c *signupSendHandlerConfig) { c.Service = (*signupSendNative)(nil) },
		"rate":     func(c *signupSendHandlerConfig) { c.DeliveryRate = nil },
		"numbers":  func(c *signupSendHandlerConfig) { c.NumberPolicy = nil },
		"clock":    func(c *signupSendHandlerConfig) { c.Now = nil },
		"actor":    func(c *signupSendHandlerConfig) { c.ActorID = "" },
		"revision": func(c *signupSendHandlerConfig) { c.PolicyRevision = 0 },
		"duration": func(c *signupSendHandlerConfig) { c.MaximumDuration = 31 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, _ := signupSendHandlerFixture(t)
			mutate(&c)
			if h, err := newSignupSendHandler(c); h != nil || err == nil {
				t.Fatal("incomplete signup Send configuration accepted")
			}
		})
	}
}

func TestSignupSendHandlerAnswersASendLimitedRefusalWith429(t *testing.T) {
	c, r, native, _, _ := signupSendHandlerFixture(t)
	native.send = func(context.Context, otp.SendRequest) (otp.SendResult, error) {
		return otp.SendResult{CommandID: "AgICAgICAgICAgICAgICAg", Outcome: identity.CommitOutcomeNotCommitted}, otp.NewSendLimitedError(12500 * time.Millisecond)
	}
	w := serveSignupSend(t, c, r)
	assertSignupSendResponse(t, w, http.StatusTooManyRequests, false, "not_committed", "AgICAgICAgICAgICAgICAg", "rate_limited")
	if w.Header().Get("Retry-After") != "13" {
		t.Fatal("send limit lost its wait", w.Header().Get("Retry-After"))
	}
}

func TestSignupSendWireDocumentsTheSendLimit(t *testing.T) {
	responses := map[string]any{}
	for _, code := range []string{"202", "429"} {
		responses[code] = map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{}}}}
	}
	applySignupPhoneResponses(responses, true, false)
	limited := responses["429"].(map[string]any)
	description, _ := limited["description"].(string)
	headers, _ := limited["headers"].(map[string]any)
	if !strings.Contains(description, "new key") || headers["Retry-After"] == nil {
		t.Fatal("signup send 429 lost its refusal and Retry-After description", limited)
	}
}
