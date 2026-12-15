package phonehttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// The native port is the deliberate domain boundary. These tests prove HTTP
// admission/publication, not account creation or native transaction effects.
type signupVerifyNative struct {
	source func(context.Context, phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error)
	verify func(context.Context, phone.SignupVerifyRequest) (otp.SigninResult, error)
}

func (n *signupVerifyNative) ResolvePhoneSignupVerifySource(ctx context.Context, r phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
	return n.source(ctx, r)
}
func (n *signupVerifyNative) Verify(ctx context.Context, r phone.SignupVerifyRequest) (otp.SigninResult, error) {
	return n.verify(ctx, r)
}
func (*signupVerifyNative) RecoverVerify(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error) {
	panic("Verify must never fall back to recovery")
}

type signupVerifyBudget struct {
	ratelimit.StrictBackend
	events   *[]string
	requests []ratelimit.AtomicBatchRequest
	before   func(context.Context, int)
	mode     string
	phase    int
}

func (*signupVerifyBudget) Name() string { return "phone-signup-http-budget" }
func (b *signupVerifyBudget) AdmitAtomicStrict(ctx context.Context, r ratelimit.AtomicBatchRequest) (ratelimit.AtomicBatchDecision, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded budget")
	}
	b.requests = append(b.requests, r)
	phase := len(b.requests)
	*b.events = append(*b.events, fmt.Sprintf("rate%d", phase))
	if b.before != nil {
		b.before(ctx, phase)
	}
	if phase == b.phase {
		switch b.mode {
		case "panic":
			panic("private-budget-diagnostic")
		case "unknown":
			return ratelimit.AtomicBatchDecision{}, ratelimit.UnknownOutcome(nil)
		case "error":
			return ratelimit.AtomicBatchDecision{}, ratelimit.ErrUnavailable
		}
	}
	allowed := phase != b.phase || b.mode != "limited"
	out := ratelimit.AtomicBatchDecision{CommandID: r.CommandID, Allowed: allowed, Decisions: make([]ratelimit.Decision, len(r.Requests))}
	for i, request := range r.Requests {
		out.Decisions[i] = ratelimit.Decision{Allowed: allowed, Remaining: request.Policy.Limit() - request.Cost, Limit: request.Policy.Limit(), Reset: request.Now.Add(request.Policy.Period()), Reason: ratelimit.ReasonAllowed}
		if !allowed {
			out.Decisions[i].Remaining = 0
			out.Decisions[i].Reason = ratelimit.ReasonLimited
			out.Decisions[i].RetryAfter = 2500 * time.Millisecond
		}
	}
	if !allowed {
		return out, ratelimit.ErrRejected
	}
	return out, ctx.Err()
}

func signupVerifyHandlerFixture(t *testing.T) (signupVerifyHandlerConfig, *http.Request, *signupVerifyNative, *signupVerifyBudget, *[]string) {
	t.Helper()
	decode, r := signupVerifyFixture(t)
	expected, _ := signupVerifyResult(t)
	events := new([]string)
	budget := &signupVerifyBudget{events: events}
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: budget, Namespace: "phone-signup-http", Key: [32]byte{9}, Now: decode.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	native := &signupVerifyNative{}
	native.source = func(ctx context.Context, request phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
		*events = append(*events, "source")
		if request.Validate() != nil || request.TenantID != "tenant-a" || request.Caller.Request.Subject.ID != "phone-signup-ingress" || request.Caller.PolicyRevision != 1 {
			t.Error("source received replacement scope or untrusted caller")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("source context is unbounded")
		}
		return phone.NewSignupVerifySource(signupVerifyOriginal(decode.Now()))
	}
	native.verify = func(ctx context.Context, request phone.SignupVerifyRequest) (otp.SigninResult, error) {
		*events = append(*events, "verify")
		if request.Validate() != nil || request.TenantID != "tenant-a" || request.SendCommandID != expected.SendCommandID || request.Caller.Request.Subject.ID != "phone-signup-ingress" {
			t.Error("native Verify lost original scope or frozen caller")
		}
		kind, id, _, err := request.Flow.Bindings()
		if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction || id != "AQEBAQEBAQEBAQEBAQEBAQ" {
			t.Error("native Verify replaced original pre-auth flow")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("Verify context is unbounded")
		}
		_, out := signupVerifyResult(t)
		return out, nil
	}
	c := signupVerifyHandlerConfig{signupVerifyDecodeConfig: decode, Service: native, VerificationRate: rate, ActorID: "phone-signup-ingress", PolicyRevision: 1, Audience: expected.Audience, SessionCookie: expected.Cookie, MaximumDuration: time.Second}
	return c, r, native, budget, events
}

func signupVerifyOriginal(now time.Time) phone.SignupVerifySourceBindings {
	return phone.SignupVerifySourceBindings{TenantID: "tenant-a", PreAuthTransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "original-signup-challenge", Signup: true, Purpose: otp.PurposePhoneVerification, Channel: otp.ChannelSMS, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(30*time.Second + time.Microsecond)}
}

func serveSignupVerify(t *testing.T, c signupVerifyHandlerConfig, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := newSignupVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertSignupVerifyDenial(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unsafe denial status=%d headers=%v", w.Code, w.Header())
	}
	var out signupVerifyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Verified || out.SessionID != "" || out.Error == "" {
		t.Fatalf("unsafe denial body: %s", w.Body.String())
	}
	for _, private := range []string{"private-", "123456", "+358", "new-user"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("denial disclosed private native/input material")
		}
	}
}

func TestSignupVerifyHandlerAdmitsOriginalAnonymousSourceBeforeOneNativeCall(t *testing.T) {
	c, r, _, budget, events := signupVerifyHandlerFixture(t)
	w := serveSignupVerify(t, c, r)
	var out signupVerifyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || !out.Verified || out.CommitOutcome != "committed" || out.SessionID != "new-session" || out.Recovery == nil {
		t.Fatalf("original signup failed: status=%d body=%s", w.Code, w.Body.String())
	}
	if !reflect.DeepEqual(*events, []string{"rate1", "source", "rate2", "verify"}) {
		t.Fatalf("wrong trust/side-effect order: %v", *events)
	}
	if len(budget.requests) != 2 || len(budget.requests[0].Requests) != 1 || len(budget.requests[1].Requests) != 2 || budget.requests[0].CommandID == budget.requests[1].CommandID {
		t.Fatal("IP was recounted, original dimensions missing or debit correlation reused")
	}
	ip, original := budget.requests[0].Requests[0], budget.requests[1].Requests
	if ip.Policy.Capacity() != 20 || original[0].Policy.Capacity() != 10 || original[0].Policy.Period() != 10*time.Minute || original[1].Policy.Capacity() != 10 || original[1].Policy.Period() != 90*time.Second+time.Microsecond {
		t.Fatal("original anonymous-flow/challenge policy changed")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || !cookies[0].Secure || !cookies[0].HttpOnly || w.Header().Get("X-CSRF-Token") == "" {
		t.Fatal("fresh native credentials not confined to selected secure headers")
	}
	if strings.Contains(w.Body.String(), cookies[0].Value) || strings.Contains(w.Body.String(), w.Header().Get("X-CSRF-Token")) {
		t.Fatal("credentials escaped response headers")
	}
}

func TestSignupVerifyHandlerPreservesNativeChallengeDistinctFromSend(t *testing.T) {
	c, r, native, budget, _ := signupVerifyHandlerFixture(t)
	native.source = func(context.Context, phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
		original := signupVerifyOriginal(c.Now())
		original.ChallengeID = "original-sms-challenge"
		return phone.NewSignupVerifySource(original)
	}
	verify := native.verify
	native.verify = func(ctx context.Context, request phone.SignupVerifyRequest) (otp.SigninResult, error) {
		out, err := verify(ctx, request)
		spec, e := out.Issuance.Session.Bindings()
		if e != nil {
			t.Fatal(e)
		}
		metadata, e := out.Issuance.Session.OTPAuthentication().Bindings()
		if e != nil {
			t.Fatal(e)
		}
		metadata.ChallengeID = "original-sms-challenge"
		authentication, e := session.NewOTPAuthentication(metadata)
		if e != nil {
			t.Fatal(e)
		}
		out.Issuance.Session, e = session.NewSessionWithOTPAndCSRF(spec, authentication, out.Issuance.Session.CSRFState())
		if e != nil {
			t.Fatal(e)
		}
		return out, err
	}
	w := serveSignupVerify(t, c, r)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("native challenge was replaced with Send: status=%d", w.Code)
	}
	if len(budget.requests) != 2 || len(budget.requests[1].Requests) != 2 {
		t.Fatal("original challenge admission missing")
	}
}

func TestSignupVerifyHandlerTransportDeniesBeforeRateOrSource(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		mutate func(*http.Request)
	}{
		{"origin", 403, func(r *http.Request) { r.Header.Set("Origin", "https://elsewhere.example") }},
		{"host", 421, func(r *http.Request) { r.Host = "elsewhere.example" }},
		{"insecure", 400, func(r *http.Request) { r.TLS = nil }},
		{"method", 405, func(r *http.Request) { r.Method = http.MethodGet }},
		{"path", 404, func(r *http.Request) { r.URL.Path += "/" }},
		{"retry-key", 400, func(r *http.Request) { r.Header.Set("Idempotency-Key", "client-attempt") }},
		{"bearer", 400, func(r *http.Request) { r.Header.Set("Authorization", "Bearer replacement") }},
		{"missing-device", 400, func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_flow="+strings.Repeat("A", 43)) }},
		{"replacement-user", 400, func(r *http.Request) {
			wire := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456","userID":"replacement"}`
			r.Body, r.ContentLength = body(wire), int64(len(wire))
		}},
		{"malformed-json", 400, func(r *http.Request) { r.Body, r.ContentLength = body(`{"flowID":`), -1 }},
		{"cancelled", 503, func(r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, r, _, _, events := signupVerifyHandlerFixture(t)
			tc.mutate(r)
			w := serveSignupVerify(t, c, r)
			assertSignupVerifyDenial(t, w, tc.status)
			if len(*events) != 0 {
				t.Fatal("transport denial acquired native/rate custody")
			}
			if tc.status == 405 && w.Header().Get("Allow") != http.MethodPost {
				t.Fatal("missing allowed method")
			}
		})
	}
}

func TestSignupVerifyHandlerRejectsNonOriginalOrExpiredSourceBeforeChallengeDebit(t *testing.T) {
	for name, mutate := range map[string]func(*phone.SignupVerifySourceBindings){
		"tenant":             func(b *phone.SignupVerifySourceBindings) { b.TenantID = "other" },
		"flow":               func(b *phone.SignupVerifySourceBindings) { b.PreAuthTransactionID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"send":               func(b *phone.SignupVerifySourceBindings) { b.SendCommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"expired":            func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = b.IssuedAt.Add(time.Minute) },
		"future":             func(b *phone.SignupVerifySourceBindings) { b.IssuedAt = b.ExpiresAt.Add(-time.Second) },
		"excessive-lifetime": func(b *phone.SignupVerifySourceBindings) { b.ExpiresAt = b.IssuedAt.Add(25 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			c, r, native, _, events := signupVerifyHandlerFixture(t)
			native.source = func(context.Context, phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
				*events = append(*events, "source")
				b := signupVerifyOriginal(c.Now())
				mutate(&b)
				return phone.NewSignupVerifySource(b)
			}
			assertSignupVerifyDenial(t, serveSignupVerify(t, c, r), 503)
			if !reflect.DeepEqual(*events, []string{"rate1", "source"}) {
				t.Fatalf("invalid source reached challenge/native work: %v", *events)
			}
		})
	}
}

func TestSignupVerifyHandlerRateFailureStopsWithoutRetry(t *testing.T) {
	for _, phase := range []int{1, 2} {
		for _, mode := range []string{"limited", "unknown", "error", "panic"} {
			t.Run(fmt.Sprintf("phase%d-%s", phase, mode), func(t *testing.T) {
				c, r, _, budget, events := signupVerifyHandlerFixture(t)
				budget.phase, budget.mode = phase, mode
				w := serveSignupVerify(t, c, r)
				status := 503
				if mode == "limited" {
					status = 429
				}
				assertSignupVerifyDenial(t, w, status)
				if mode == "limited" && w.Header().Get("Retry-After") != "3" {
					t.Fatal("known exhaustion lost bounded retry delay")
				}
				want := []string{"rate1"}
				if phase == 2 {
					want = append(want, "source", "rate2")
				}
				if !reflect.DeepEqual(*events, want) {
					t.Fatalf("failure retried or bypassed admission: %v", *events)
				}
			})
		}
	}
}

func TestSignupVerifyHandlerSourceFailureAndCancellationStopConsumption(t *testing.T) {
	for _, mode := range []string{"error", "panic", "zero", "cancel-source", "cancel-rate"} {
		t.Run(mode, func(t *testing.T) {
			c, r, native, budget, events := signupVerifyHandlerFixture(t)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			original := native.source
			native.source = func(ctx context.Context, request phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
				out, err := original(ctx, request)
				switch mode {
				case "error":
					return out, errors.New("private-source-diagnostic")
				case "panic":
					panic("private-source-diagnostic")
				case "zero":
					return phone.SignupVerifySource{}, nil
				case "cancel-source":
					cancel()
				}
				return out, err
			}
			if mode == "cancel-rate" {
				budget.before = func(_ context.Context, phase int) {
					if phase == 2 {
						cancel()
					}
				}
			}
			assertSignupVerifyDenial(t, serveSignupVerify(t, c, r), 503)
			for _, event := range *events {
				if event == "verify" {
					t.Fatal("failed original custody consumed a challenge")
				}
			}
		})
	}
}

func TestSignupVerifyHandlerNativeAmbiguityNeverRetriesOrPublishesCredentials(t *testing.T) {
	for _, mode := range []string{"error", "unknown", "replay", "panic", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			c, r, native, _, events := signupVerifyHandlerFixture(t)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			original := native.verify
			native.verify = func(ctx context.Context, request phone.SignupVerifyRequest) (otp.SigninResult, error) {
				out, err := original(ctx, request)
				switch mode {
				case "error":
					return out, errors.New("private-native-diagnostic")
				case "unknown":
					out.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
				case "replay":
					out.Issuance.Replayed = true
				case "panic":
					panic("private-native-diagnostic")
				case "cancel":
					cancel()
				}
				return out, err
			}
			w := serveSignupVerify(t, c, r)
			assertSignupVerifyDenial(t, w, 503)
			if !reflect.DeepEqual(*events, []string{"rate1", "source", "rate2", "verify"}) {
				t.Fatalf("native Verify retried: %v", *events)
			}
			var out signupVerifyResponse
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			if mode != "panic" && (out.CommandID == "" || out.Recovery == nil) {
				t.Fatal("failure lost original code-free reconciliation")
			}
			if mode == "unknown" && out.CommitOutcome != "unknown" {
				t.Fatal("ambiguity became rollback or success")
			}
		})
	}
}

func TestSignupVerifyHandlerConstructionRejectsIncompleteCompositionWithoutIO(t *testing.T) {
	for name, mutate := range map[string]func(*signupVerifyHandlerConfig){
		"nil-service":           func(c *signupVerifyHandlerConfig) { c.Service = nil },
		"typed-nil":             func(c *signupVerifyHandlerConfig) { c.Service = (*signupVerifyNative)(nil) },
		"nil-rate":              func(c *signupVerifyHandlerConfig) { c.VerificationRate = nil },
		"no-clock":              func(c *signupVerifyHandlerConfig) { c.Now = nil },
		"no-actor":              func(c *signupVerifyHandlerConfig) { c.ActorID = "" },
		"no-policy":             func(c *signupVerifyHandlerConfig) { c.PolicyRevision = 0 },
		"no-audience":           func(c *signupVerifyHandlerConfig) { c.Audience = "" },
		"long-audience":         func(c *signupVerifyHandlerConfig) { c.Audience = strings.Repeat("x", 257) },
		"flow-session-cookie":   func(c *signupVerifyHandlerConfig) { c.SessionCookie = c.FlowCookie },
		"device-session-cookie": func(c *signupVerifyHandlerConfig) { c.SessionCookie = c.Device.Cookie },
		"zero-timeout":          func(c *signupVerifyHandlerConfig) { c.MaximumDuration = 0 },
		"long-timeout":          func(c *signupVerifyHandlerConfig) { c.MaximumDuration = 31 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _, events := signupVerifyHandlerFixture(t)
			mutate(&c)
			if h, err := newSignupVerifyHandler(c); err == nil || h != nil {
				t.Fatal("incomplete composition accepted")
			}
			if len(*events) != 0 {
				t.Fatal("constructor performed IO")
			}
		})
	}
}

func TestSignupVerifyHandlerRebindingPreservesHeaderCustody(t *testing.T) {
	for _, shortCircuit := range []bool{false, true} {
		t.Run(fmt.Sprint(shortCircuit), func(t *testing.T) {
			c, r, _, _, events := signupVerifyHandlerFixture(t)
			h, err := newSignupVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			h, err = identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/phone", Middleware: identityhttp.Middleware{Name: "publication", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header()["set-cookie"] = []string{"replacement=value"}
					w.Header()["x-csrf-token"] = []string{"replacement"}
					w.Header()["cache-control"] = []string{"public"}
					w.Header().Set("Trailer", "X-CSRF-Token")
					if shortCircuit {
						w.WriteHeader(403)
					} else {
						next.ServeHTTP(w, r)
						next.ServeHTTP(w, r)
					}
					w.Header()[http.TrailerPrefix+"Set-Cookie"] = []string{"replacement=value"}
					w.Header()[http.TrailerPrefix+"X-CSRF-Token"] = []string{"replacement"}
				})
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			response := w.Result()
			if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || response.Trailer.Get("Set-Cookie") != "" || response.Trailer.Get("X-CSRF-Token") != "" {
				t.Fatal("middleware changed protected headers or published trailers")
			}
			if shortCircuit {
				if w.Code != 403 || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || !reflect.DeepEqual(*events, []string{"rate1", "source", "rate2"}) {
					t.Fatal("short circuit manufactured credentials or native work")
				}
			} else if w.Code != 200 || len(response.Cookies()) != 1 || response.Cookies()[0].Name != "__Host-identity_session" || response.Header.Get("X-CSRF-Token") == "replacement" || !reflect.DeepEqual(*events, []string{"rate1", "source", "rate2", "verify"}) {
				t.Fatal("rebound handler lost fresh credentials or repeated native work")
			}
		})
	}
}

type signupVerifyLateCancelWriter struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
	armed  bool
}

func (w *signupVerifyLateCancelWriter) Header() http.Header {
	if w.armed {
		w.cancel()
	}
	return w.ResponseRecorder.Header()
}

func TestSignupVerifyHandlerCancellationAtPublicationWithholdsCredentialHeaders(t *testing.T) {
	c, r, native, _, _ := signupVerifyHandlerFixture(t)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	w := &signupVerifyLateCancelWriter{ResponseRecorder: httptest.NewRecorder(), cancel: cancel}
	original := native.verify
	native.verify = func(ctx context.Context, request phone.SignupVerifyRequest) (otp.SigninResult, error) {
		out, err := original(ctx, request)
		w.armed = true
		return out, err
	}
	h, err := newSignupVerifyHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	h.ServeHTTP(w, r.WithContext(ctx))
	if w.Result().Header.Get("Set-Cookie") != "" || w.Result().Header.Get("X-CSRF-Token") != "" {
		t.Fatal("late cancellation published credentials")
	}
}

func TestSignupVerifyHandlerNeverExtendsInboundDeadline(t *testing.T) {
	c, r, native, budget, _ := signupVerifyHandlerFixture(t)
	deadline := time.Now().Add(500 * time.Millisecond)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	check := func(ctx context.Context) {
		got, ok := ctx.Deadline()
		if !ok || got.After(deadline) {
			t.Error("handler extended inbound deadline")
		}
	}
	budget.before = func(ctx context.Context, _ int) { check(ctx) }
	source, verify := native.source, native.verify
	native.source = func(ctx context.Context, r phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
		check(ctx)
		return source(ctx, r)
	}
	native.verify = func(ctx context.Context, r phone.SignupVerifyRequest) (otp.SigninResult, error) {
		check(ctx)
		return verify(ctx, r)
	}
	if w := serveSignupVerify(t, c, r.WithContext(ctx)); w.Code != 200 {
		t.Fatalf("bounded original request denied: %d", w.Code)
	}
}
