package ssohttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// These doubles delimit transport proof. Native Reference composition must
// separately prove original password/TOTP, stored CSRF and durable issuance.
type breakGlassIssueTestOwner struct {
	calls   int
	browser BreakGlassIssueBrowser
	request BreakGlassIssueRequest
	result  BreakGlassIssueResult
	err     error
	after   func()
}

func (o *breakGlassIssueTestOwner) IssueBreakGlass(_ context.Context, b BreakGlassIssueBrowser, r BreakGlassIssueRequest) (BreakGlassIssueResult, error) {
	o.calls++
	o.browser, o.request = b, r
	if o.after != nil {
		o.after()
	}
	return o.result, o.err
}

type breakGlassIssueTestRate struct {
	calls     int
	operation string
	user      identity.UserID
	err       error
	retry     time.Duration
}

func (*breakGlassIssueTestRate) Configured() bool { return true }
func (a *breakGlassIssueTestRate) AdmitBreakGlassIssue(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.calls++
	a.operation, a.user = operation, user
	return a.retry, a.err
}

func breakGlassIssueHandlerFixture(t *testing.T) (BreakGlassIssueConfig, *breakGlassIssueTestOwner, *breakGlassIssueTestRate, func(string) *http.Request) {
	t.Helper()
	c, directory, _, cookie, csrf := directoryHTTPFixture(t)
	c.Network.Limits.MaximumFields = 8
	c.Network.Limits.MaximumBodyBytes = 8192
	c.Network.Limits.MaximumDecodedBytes = 4096
	op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.break-glass.issue", SchemaID: "identity.sso.break-glass.issue.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	receipt := directory.receipt(op.OperationID, directory.completion, 7)
	receipt.Binding.UserID, receipt.Binding.RecordID = "named-recipient", "configured-org"
	receipt.Binding.ActorKind = authorization.SubjectUser
	receipt.Binding.SchemaID, receipt.Feature.Operation = op.SchemaID, op
	receipt.Feature.AfterVersion = 7
	if err := receipt.Validate(); err != nil {
		t.Fatal(err)
	}
	owner := &breakGlassIssueTestOwner{result: BreakGlassIssueResult{Receipt: receipt, AuditID: receipt.AuditEventID, ExpiresAt: c.Now().UTC().Truncate(time.Second).Add(15 * time.Minute)}}
	owner.result.Reveal = func(ctx context.Context, use func(context.Context, []byte) error) error {
		proof := []byte("synthetic-native-proof")
		defer clear(proof)
		return use(ctx, proof)
	}
	rate := &breakGlassIssueTestRate{}
	config := BreakGlassIssueConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, AdminRate: rate, Owner: owner, Now: c.Now, MaximumDuration: c.MaximumDuration}
	request := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/sso/break-glass/issue", strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", "original-browser-issuance")
		return r
	}
	return config, owner, rate, request
}

func breakGlassIssueHandler(t *testing.T, c BreakGlassIssueConfig) http.Handler {
	t.Helper()
	h, err := NewBreakGlassIssueHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestBreakGlassIssueHTTPFreshAndMatchingRetry(t *testing.T) {
	c, owner, rate, request := breakGlassIssueHandlerFixture(t)
	reveals := 0
	originalReveal := owner.result.Reveal
	owner.result.Reveal = func(ctx context.Context, use func(context.Context, []byte) error) error {
		reveals++
		return originalReveal(ctx, use)
	}
	h := breakGlassIssueHandler(t, c)
	var command string
	for i := range 2 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(breakGlassIssueBody))
		var result map[string]json.RawMessage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("status=%d: %s", w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("issuance was cacheable or issued session/redirect headers")
		}
		if string(result["commitOutcome"]) != `"committed"` || string(result["auditID"]) != `"original-event"` {
			t.Fatal("lost original safe committed metadata")
		}
		if i == 0 {
			command = string(result["commandID"])
			if len(result) != 5 || string(result["capability"]) != `"synthetic-native-proof"` || len(result["expiresAt"]) == 0 || reveals != 1 {
				t.Fatal("fresh acknowledged commit lost its single native reveal")
			}
			owner.result.ExpiresAt, owner.result.Reveal = time.Time{}, nil
		} else if len(result) != 3 || string(result["commandID"]) != command || result["capability"] != nil || result["expiresAt"] != nil || reveals != 1 {
			t.Fatal("matching committed retry redisclosed or invented original expiry")
		}
		for _, forbidden := range []string{"directory-owner", "named-recipient", "configured-org", "restore owner access"} {
			if strings.Contains(w.Body.String(), forbidden) {
				t.Fatal("response disclosed request authority or protected reason")
			}
		}
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-browser-issuance"))
	wantKey, _ := key.Digest([32]byte{1})
	gotKey, _ := owner.request.Key.Digest([32]byte{1})
	if gotKey != wantKey || owner.request.Reason != "  restore owner access  " || owner.request.Recipient != "named-recipient" || owner.browser.Cookie.Token() == "" || owner.browser.CSRF == (session.CSRFToken{}) || owner.browser.TenantID != testTenant || owner.browser.Network.String() != "192.0.2.17" || rate.user != "directory-owner" || rate.operation != "identity.sso.break-glass.issue" || rate.calls != 2 || owner.calls != 2 {
		t.Fatal("lost original browser/request custody or current primary quota identity")
	}
}

func TestBreakGlassIssueHTTPRejectsBeforeNativeWork(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"missing key", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"malformed key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "not a token") }, 400},
		{"duplicate key", func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") }, 403},
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 400},
		{"missing cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"duplicate cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: "other"}) }, 403},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") }, 403},
		{"foreign origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") }, 403},
		{"missing csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"duplicate csrf", func(r *http.Request) { r.Header.Add("X-CSRF-Token", "other") }, 403},
		{"insecure route", func(r *http.Request) { r.TLS = nil }, 403},
		{"foreign host", func(r *http.Request) { r.Host = "other.example" }, 403},
		{"untrusted forwarding", func(r *http.Request) { r.Header.Set("Forwarded", "host=other.example;proto=https") }, 403},
		{"query", func(r *http.Request) { r.URL.RawQuery = "recipient=other" }, 400},
		{"empty query", func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"wrong method", func(r *http.Request) { r.Method = http.MethodGet }, 400},
		{"wrong path", func(r *http.Request) { r.URL.Path += "/" }, 400},
		{"encoded path", func(r *http.Request) { r.URL.RawPath = "/v1/sso/break-glass/%69ssue" }, 400},
		{"trailer", func(r *http.Request) { r.Trailer = http.Header{"Reason": {"other"}} }, 400},
		{"empty body", func(r *http.Request) {
			r.Body = http.NoBody
		}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := breakGlassIssueHandlerFixture(t)
			r := request(breakGlassIssueBody)
			tc.mutate(r)
			w := httptest.NewRecorder()
			breakGlassIssueHandler(t, c).ServeHTTP(w, r)
			if w.Code != tc.status || owner.calls != 0 || rate.calls != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d native=%d rate=%d", w.Code, owner.calls, rate.calls)
			}
		})
	}
}

func TestBreakGlassIssueHTTPNativeAndProjectionFailuresNeverReveal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*breakGlassIssueTestOwner, *breakGlassIssueTestRate)
		status int
		calls  int
	}{
		{"quota", func(_ *breakGlassIssueTestOwner, r *breakGlassIssueTestRate) {
			r.err, r.retry = identityhttp.ErrRateLimited, 2*time.Second
		}, 429, 0},
		{"quota unavailable", func(_ *breakGlassIssueTestOwner, r *breakGlassIssueTestRate) { r.err = errors.New("private") }, 503, 0},
		{"owner denied", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.err = sso.ErrForbidden }, 403, 1},
		{"owner conflict", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.err = sso.ErrConflict }, 409, 1},
		{"owner unavailable", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.err = errors.New("private") }, 503, 1},
		{"unknown original", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Outcome = identity.CommitOutcomeUnknown
		}, 503, 1},
		{"foreign actor", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Binding.ActorID = "other"
		}, 503, 1},
		{"recipient used as actor", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Binding.ActorID = "named-recipient"
		}, 503, 1},
		{"foreign recipient", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Binding.UserID = "other"
		}, 503, 1},
		{"foreign tenant", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Binding.TenantID = "other"
		}, 503, 1},
		{"foreign organization", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Binding.RecordID = "other"
		}, 503, 1},
		{"foreign operation", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Binding.OperationID = "identity.sso.break-glass.consume"
		}, 503, 1},
		{"foreign schema", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Feature.Operation.SchemaID = "other"
		}, 503, 1},
		{"foreign owner", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Feature.Operation.Owner = "other"
		}, 503, 1},
		{"no feature", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.result.Receipt.Feature = nil }, 503, 1},
		{"wrong revision", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Feature.BeforeVersion = 6
		}, 503, 1},
		{"changed policy", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.Receipt.Feature.AfterVersion = 8
		}, 503, 1},
		{"mismatched audit", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.result.AuditID = "other" }, 503, 1},
		{"missing fresh audit", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.result.AuditID = "" }, 503, 1},
		{"expired grant", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.ExpiresAt = o.result.ExpiresAt.Add(-time.Hour)
		}, 503, 1},
		{"extended grant", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.ExpiresAt = o.result.ExpiresAt.Add(time.Hour)
		}, 503, 1},
		{"fractional expiry", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) {
			o.result.ExpiresAt = o.result.ExpiresAt.Add(time.Nanosecond)
		}, 503, 1},
		{"expiry without reveal", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.result.Reveal = nil }, 503, 1},
		{"reveal without expiry", func(o *breakGlassIssueTestOwner, _ *breakGlassIssueTestRate) { o.result.ExpiresAt = time.Time{} }, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, owner, rate, request := breakGlassIssueHandlerFixture(t)
			reveals := 0
			owner.result.Reveal = func(context.Context, func(context.Context, []byte) error) error { reveals++; return nil }
			tc.mutate(owner, rate)
			w := httptest.NewRecorder()
			breakGlassIssueHandler(t, c).ServeHTTP(w, request(breakGlassIssueBody))
			if w.Code != tc.status || owner.calls != tc.calls || reveals != 0 || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "capability") || strings.Contains(w.Body.String(), "expiresAt") || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("status=%d native=%d reveals=%d", w.Code, owner.calls, reveals)
			}
			if tc.status == 429 && w.Header().Get("Retry-After") != "2" {
				t.Fatal("shared admin denial lost bounded Retry-After")
			}
		})
	}
}

func TestBreakGlassIssueHTTPValidNoncommittedOutcomesHaveNoCredential(t *testing.T) {
	for _, tc := range []struct {
		outcome identity.CommitOutcome
		status  int
	}{{identity.CommitOutcomeUnknown, 503}, {identity.CommitOutcomeNotCommitted, 503}, {identity.CommitOutcomeConflict, 409}, {identity.CommitOutcomeInProgress, 409}} {
		t.Run(fmt.Sprint(tc.outcome), func(t *testing.T) {
			c, owner, _, request := breakGlassIssueHandlerFixture(t)
			owner.result.Receipt.Outcome = tc.outcome
			owner.result.Receipt.Feature.BeforeVersion, owner.result.Receipt.Feature.AfterVersion = 0, 0
			owner.result.Receipt.AuditEventID, owner.result.AuditID = "", ""
			owner.result.ExpiresAt, owner.result.Reveal = time.Time{}, nil
			if tc.outcome == identity.CommitOutcomeInProgress {
				owner.result.Receipt.RetryAfter = time.Second
			}
			if err := owner.result.Receipt.Validate(); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			breakGlassIssueHandler(t, c).ServeHTTP(w, request(breakGlassIssueBody))
			if w.Code != tc.status || strings.Contains(w.Body.String(), "commandID") || strings.Contains(w.Body.String(), "capability") || strings.Contains(w.Body.String(), "expiresAt") {
				t.Fatal("uncommitted result became a disclosed success projection")
			}
		})
	}
}

func TestBreakGlassIssueHTTPCurrentSessionFencesNativeWorkAndDisclosure(t *testing.T) {
	for _, name := range []string{"expired observation", "expired csrf bound", "canceled", "expired after owner"} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, request := breakGlassIssueHandlerFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			r := request(breakGlassIssueBody)
			reveals := 0
			owner.result.Reveal = func(context.Context, func(context.Context, []byte) error) error { reveals++; return nil }
			switch name {
			case "expired observation":
				now = now.Add(time.Minute)
			case "expired csrf bound":
				now = now.Add(25 * time.Hour)
			case "canceled":
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			case "expired after owner":
				owner.after = func() { now = now.Add(time.Minute) }
			}
			w := httptest.NewRecorder()
			breakGlassIssueHandler(t, c).ServeHTTP(w, r)
			if w.Code == 200 || reveals != 0 || strings.Contains(w.Body.String(), "capability") {
				t.Fatal("expired or canceled current authority reached disclosure")
			}
			if name != "expired after owner" && owner.calls != 0 {
				t.Fatal("expired or canceled primary observation reached native issue")
			}
		})
	}
}

func TestBreakGlassIssueHTTPRevealIsSingleBoundedAndDeferred(t *testing.T) {
	for _, name := range []string{"no callback", "twice", "empty", "oversized", "invalid text", "nil context", "callback error ignored", "error after callback", "panic after callback", "canceled after callback", "expired after callback", "observation expired after callback"} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, request := breakGlassIssueHandlerFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			r := request(breakGlassIssueBody)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			w := &breakGlassIssueCommitRecorder{ResponseRecorder: httptest.NewRecorder()}
			owner.result.Reveal = func(ctx context.Context, use func(context.Context, []byte) error) error {
				if name == "no callback" {
					return nil
				}
				proof := []byte("synthetic-native-proof")
				defer clear(proof)
				switch name {
				case "empty":
					proof = nil
				case "oversized":
					proof = make([]byte, 4097)
				case "invalid text":
					proof = []byte{0xff}
				case "nil context":
					ctx = nil
				}
				err := use(ctx, proof)
				if w.committed {
					t.Fatal("response was committed inside the borrowed native reveal callback")
				}
				switch name {
				case "twice":
					_ = use(ctx, proof)
				case "callback error ignored":
					_ = use(ctx, nil)
					return nil
				case "error after callback":
					return errors.New("private reveal failure")
				case "panic after callback":
					panic("private reveal failure")
				case "canceled after callback":
					cancel()
				case "expired after callback":
					now = now.Add(16 * time.Minute)
				case "observation expired after callback":
					now = now.Add(time.Minute)
				}
				return err
			}
			breakGlassIssueHandler(t, c).ServeHTTP(w, r)
			if w.Code != 503 || strings.Contains(w.Body.String(), "synthetic-native-proof") || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "expiresAt") {
				t.Fatalf("failed native reveal disclosed success: status=%d", w.Code)
			}
		})
	}
}

type breakGlassIssueCommitRecorder struct {
	*httptest.ResponseRecorder
	committed bool
}

func (w *breakGlassIssueCommitRecorder) WriteHeader(status int) {
	w.committed = true
	w.ResponseRecorder.WriteHeader(status)
}
func (w *breakGlassIssueCommitRecorder) Write(body []byte) (int, error) {
	w.committed = true
	return w.ResponseRecorder.Write(body)
}

type breakGlassIssueAliasingWriter struct {
	*httptest.ResponseRecorder
	borrowed []byte
}

func (w *breakGlassIssueAliasingWriter) Write(body []byte) (int, error) {
	w.borrowed = body
	return w.ResponseRecorder.Write(body)
}

func TestBreakGlassIssueHTTPOwnedResponseClearedAndOpaqueTextPreserved(t *testing.T) {
	c, owner, _, request := breakGlassIssueHandlerFixture(t)
	owner.result.Reveal = func(ctx context.Context, use func(context.Context, []byte) error) error {
		proof := []byte(`synthetic-"\-proof`)
		defer clear(proof)
		return use(ctx, proof)
	}
	w := &breakGlassIssueAliasingWriter{ResponseRecorder: httptest.NewRecorder()}
	breakGlassIssueHandler(t, c).ServeHTTP(w, request(breakGlassIssueBody))
	var result struct{ Capability string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Capability != `synthetic-"\-proof` {
		t.Fatal("native opaque text was changed or encoded again")
	}
	if len(w.borrowed) == 0 {
		t.Fatal("no bounded owned response was written")
	}
	for _, b := range w.borrowed {
		if b != 0 {
			t.Fatal("adapter-owned response bytes survived synchronous delivery")
		}
	}
}

func TestBreakGlassIssueHTTPConfigAndCustodyRemainExplicit(t *testing.T) {
	c, _, _, _ := breakGlassIssueHandlerFixture(t)
	for _, mutate := range []func(*BreakGlassIssueConfig){
		func(c *BreakGlassIssueConfig) { c.Owner = nil },
		func(c *BreakGlassIssueConfig) { var owner *breakGlassIssueTestOwner; c.Owner = owner },
		func(c *BreakGlassIssueConfig) { c.AdminRate = nil },
		func(c *BreakGlassIssueConfig) { var rate *breakGlassIssueTestRate; c.AdminRate = rate },
		func(c *BreakGlassIssueConfig) { c.Sessions = nil },
		func(c *BreakGlassIssueConfig) { c.Now = nil },
		func(c *BreakGlassIssueConfig) { c.TrustedOrigins = nil },
		func(c *BreakGlassIssueConfig) { c.MaximumDuration = 0 },
		func(c *BreakGlassIssueConfig) { c.MaximumDuration = 6 * time.Second },
	} {
		copy := c
		mutate(&copy)
		if h, err := NewBreakGlassIssueHandler(copy); err == nil || h != nil {
			t.Fatal("accepted missing configured current authority")
		}
	}
	for _, custody := range []any{BreakGlassIssueBrowser{TenantID: "protected-tenant"}, BreakGlassIssueResult{AuditID: "protected-audit"}} {
		if _, err := json.Marshal(custody); err == nil || strings.Contains(fmt.Sprintf("%+v", custody), "protected-") {
			t.Fatal("native custody or disclosure metadata serialized implicitly")
		}
	}
}
