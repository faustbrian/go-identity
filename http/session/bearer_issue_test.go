package sessionhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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

const bearerIssueTestPath = "/v1/session/bearer-issue"

var _ sessionhttp.BearerIssueRateLimiter = (*identityhttp.KeyedSecretRateLimiter)(nil)

type bearerIssueRate struct {
	calls  int
	result identityhttp.AuthRateResult
	err    error
}

func (*bearerIssueRate) Configured() bool { return true }
func (r *bearerIssueRate) AdmitSessionBearerIssueIP(ctx context.Context, facts identityhttp.NetworkFacts) (identityhttp.AuthRateResult, error) {
	r.calls++
	if _, bounded := ctx.Deadline(); !bounded || facts.TenantID() != "tenant-a" || facts.ClientIP().String() != "198.51.100.8" {
		return identityhttp.AuthRateResult{}, identityhttp.ErrUnavailable
	}
	return r.result, r.err
}

func bearerIssueConfig(t *testing.T, transport session.BearerTransport) (sessionhttp.BearerIssueConfig, *bearerIssueRate) {
	t.Helper()
	now := time.Date(2026, 12, 15, 21, 0, 0, 0, time.UTC)
	rate := &bearerIssueRate{result: identityhttp.AuthRateResult{Allowed: true}}
	return sessionhttp.BearerIssueConfig{
		Network: identityhttp.NetworkConfig{
			Limits:               identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 8192, MaximumDecodedBytes: 8192, MaximumFields: 32, MaximumDepth: 4},
			MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}},
		},
		Origin: "https://app.example", Transport: transport,
		Rate: rate, Now: func() time.Time { return now }, MaximumDuration: time.Second,
		Issue: func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
			return session.BearerIssueResult{}, identity.ForbiddenError{}
		},
	}, rate
}

func bearerIssueRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, bearerIssueTestPath, strings.NewReader(body))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.8:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	return r
}

func bearerIssueRouter(t *testing.T, c sessionhttp.BearerIssueConfig, middleware ...identityhttp.MiddlewareDescriptor) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewBearerIssueOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/session", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	cors := identityhttp.CORSRoutePolicy{Method: http.MethodPost, Path: bearerIssueTestPath, Credentials: identityhttp.CORSBearerCredentials,
		Origins: []identityhttp.Origin{c.Origin}, AllowedHeaders: []string{"Content-Type"}}
	if c.Transport == session.BearerTransportResponseHeader {
		cors.ExposedHeaders = []string{"X-Identity-Session-Bearer", "X-Identity-Session-Bearer-Expires-At"}
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, CORS: []identityhttp.CORSRoutePolicy{cors}, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Bearer issuance transport", Version: "1"}}, ops, middleware)
	if err != nil || len(doc.Operations()) != 1 {
		t.Fatal("independent route and wire composition failed", err)
	}
	return h
}

func assertBearerIssueProtected(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("issuance response lost no-store or cookie isolation")
	}
}

func TestBearerIssueHTTPDeliversOnlyTheSelectedOwnerCustodyOnce(t *testing.T) {
	for _, transport := range []session.BearerTransport{session.BearerTransportBody, session.BearerTransportResponseHeader} {
		t.Run(string(transport), func(t *testing.T) {
			c, rate := bearerIssueConfig(t, transport)
			token, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			bearer, err := session.NewBearerIssueToken(token)
			if err != nil {
				t.Fatal(err)
			}
			expires := c.Now().Add(time.Minute)
			calls := 0
			continuation := strings.Repeat("c", 32)
			c.Issue = func(ctx context.Context, facts identityhttp.NetworkFacts, in session.BearerIssueRequest) (session.BearerIssueResult, error) {
				calls++
				wire, err := in.Continuation.Reveal()
				if _, bounded := ctx.Deadline(); !bounded || err != nil || wire != continuation || in.Origin != string(c.Origin) || facts.TenantID() != "tenant-a" || facts.ClientIP().String() != "198.51.100.8" {
					t.Error("owner did not receive exact bounded tenant and continuation custody")
				}
				// This deliberate authority-boundary fixture supplies owned custody,
				// not a capability verifier, command executor or production issuer.
				return session.BearerIssueResult{Bearer: bearer, ExpiresAt: expires, NoStore: true, Transport: transport}, nil
			}
			h := bearerIssueRouter(t, c)
			for attempt := 0; attempt < 2; attempt++ {
				r := bearerIssueRequest(`{"continuation":"` + continuation + `"}`)
				r.Header.Set("Cookie", "__Host-identity_session=ignored; __Host-identity_session=also-ignored")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				assertBearerIssueProtected(t, w)
				if attempt == 1 {
					if w.Code != 503 || strings.Contains(w.Body.String(), "access_token") || w.Header().Get("X-Identity-Session-Bearer") != "" {
						t.Fatal("already revealed custody was delivered again")
					}
					continue
				}
				if w.Code != 200 {
					t.Fatal("selected delivery denied", w.Code)
				}
				var revealed string
				if transport == session.BearerTransportBody {
					var out map[string]any
					if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 3 || out["token_type"] != "Bearer" || out["expires_at"] != expires.Format(time.RFC3339Nano) {
						t.Fatal("noncanonical JSON bearer envelope")
					}
					revealed, _ = out["access_token"].(string)
					if w.Header().Get("X-Identity-Session-Bearer") != "" || w.Header().Get("Access-Control-Expose-Headers") != "" {
						t.Fatal("body transport exposed bearer headers")
					}
				} else {
					revealed = w.Header().Get("X-Identity-Session-Bearer")
					if w.Body.Len() != 0 || w.Header().Get("X-Identity-Session-Bearer-Expires-At") != expires.Format(time.RFC3339Nano) || !strings.Contains(strings.ToLower(w.Header().Get("Access-Control-Expose-Headers")), "x-identity-session-bearer") {
						t.Fatal("noncanonical header bearer envelope")
					}
				}
				if _, err := session.ParseToken(revealed); err != nil || strings.Contains(w.Body.String(), continuation) {
					t.Fatal("missing owner bearer or leaked continuation")
				}
			}
			if calls != 2 || rate.calls != 2 {
				t.Fatal("transport repeated or bypassed owned stages")
			}
		})
	}
}

func TestBearerIssueHTTPRejectsChangedEnvelopeBeforeOwner(t *testing.T) {
	c, rate := bearerIssueConfig(t, session.BearerTransportBody)
	calls := 0
	c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
		calls++
		return session.BearerIssueResult{}, identity.ForbiddenError{}
	}
	h := bearerIssueRouter(t, c)
	validBody := `{"continuation":"` + strings.Repeat("c", 32) + `"}`
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"authorization", func(r *http.Request) { r.Header.Set("Authorization", "Bearer forbidden") }, 400},
		{"empty authorization", func(r *http.Request) { r.Header["authorization"] = []string{""} }, 400},
		{"proxy authorization", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer forbidden") }, 400},
		{"idempotency", func(r *http.Request) { r.Header.Set("Idempotency-Key", "forbidden") }, 400},
		{"query", func(r *http.Request) { r.URL.RawQuery = "continuation=forbidden" }, 400},
		{"trailer", func(r *http.Request) { r.Trailer = http.Header{"Continuation": []string{"forbidden"}} }, 400},
		{"transport header", func(r *http.Request) { r.Header.Set("X-Identity-Session-Bearer-Transport", "response-header") }, 400},
		{"form media", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, 400},
		{"unsupported charset", func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-16") }, 400},
		{"compressed body", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 400},
		{"missing origin", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"foreign origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"duplicate origin", func(r *http.Request) { r.Header.Add("Origin", string(c.Origin)) }, 400},
		{"unknown host", func(r *http.Request) { r.Host = "other.example" }, 421},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bearerIssueRequest(validBody)
			tc.mutate(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			assertBearerIssueProtected(t, w)
			if w.Code != tc.status || w.Header().Get("X-Identity-Session-Bearer") != "" {
				t.Fatal("changed ingress admitted", w.Code)
			}
		})
	}
	for _, body := range []string{`{}`, `{"continuation":null}`, `{"Continuation":"` + strings.Repeat("c", 32) + `"}`, `{"continuation":"short"}`, `{"continuation":"` + strings.Repeat("c", 4097) + `"}`, `{"continuation":"` + strings.Repeat("c", 32) + `","transport":"body"}`, `{"continuation":"` + strings.Repeat("c", 32) + `","continuation":"` + strings.Repeat("d", 32) + `"}`, validBody + `{}`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, bearerIssueRequest(body))
		if w.Code != 400 {
			t.Fatal("noncanonical continuation JSON admitted", w.Code)
		}
	}
	if calls != 0 || rate.calls != 0 {
		t.Fatal("invalid ingress reached native issuance or debit")
	}
}

func TestBearerIssueHTTPWithholdsEveryFailedOwnerResult(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*session.BearerIssueResult) error
		status int
	}{
		{"denied", func(*session.BearerIssueResult) error { return identity.ForbiddenError{} }, 403},
		{"replay", func(*session.BearerIssueResult) error { return identity.ConflictError{} }, 409},
		{"unknown", func(*session.BearerIssueResult) error {
			return identity.UnknownCommitError{CommandID: adminStatusCommand}
		}, 503},
		{"diagnostic", func(*session.BearerIssueResult) error { return errors.New("private native credential diagnostic") }, 503},
		{"owner panic", func(*session.BearerIssueResult) error { panic("private native credential diagnostic") }, 503},
		{"no-store absent", func(out *session.BearerIssueResult) error { out.NoStore = false; return nil }, 503},
		{"expired", func(out *session.BearerIssueResult) error { out.ExpiresAt = time.Time{}; return nil }, 503},
		{"exclusive expiry boundary", func(out *session.BearerIssueResult) error {
			out.ExpiresAt = out.ExpiresAt.Add(-time.Minute)
			return nil
		}, 503},
		{"invalid RFC3339 expiry", func(out *session.BearerIssueResult) error {
			out.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			return nil
		}, 503},
		{"missing custody", func(out *session.BearerIssueResult) error { out.Bearer = session.BearerIssueToken{}; return nil }, 503},
		{"transport mismatch", func(out *session.BearerIssueResult) error {
			out.Transport = session.BearerTransportResponseHeader
			return nil
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := bearerIssueConfig(t, session.BearerTransportBody)
			token, _ := session.NewToken(32)
			bearer, _ := session.NewBearerIssueToken(token)
			c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
				out := session.BearerIssueResult{Bearer: bearer, ExpiresAt: c.Now().Add(time.Minute), Transport: c.Transport, NoStore: true}
				err := tc.mutate(&out)
				return out, err
			}
			w := httptest.NewRecorder()
			bearerIssueRouter(t, c).ServeHTTP(w, bearerIssueRequest(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
			assertBearerIssueProtected(t, w)
			if w.Code != tc.status || w.Header().Get("X-Identity-Session-Bearer") != "" || strings.Contains(w.Body.String(), "access_token") || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), adminStatusCommand) {
				t.Fatal("failed result disclosed bearer or diagnostic", w.Code)
			}
			if _, err := bearer.Reveal(); err != nil {
				t.Fatal("denied or malformed result burned undelivered bearer custody")
			}
		})
	}
}

func TestBearerIssueHTTPRateDenialAndPreflightNeverIssue(t *testing.T) {
	c, rate := bearerIssueConfig(t, session.BearerTransportBody)
	rate.result = identityhttp.AuthRateResult{RetryAfter: 1500 * time.Millisecond}
	rate.err = identityhttp.ErrRateLimited
	h := bearerIssueRouter(t, c)
	r := bearerIssueRequest(`{"continuation":"` + strings.Repeat("c", 32) + `"}`)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 429 || w.Header().Get("Retry-After") != "2" {
		t.Fatal("rate denial lost stable retry metadata", w.Code)
	}
	r = bearerIssueRequest("")
	r.Method = http.MethodOptions
	r.Header.Set("Access-Control-Request-Method", http.MethodPost)
	r.Header.Set("Access-Control-Request-Headers", "content-type")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || rate.calls != 1 {
		t.Fatal("preflight entered protected issuance")
	}
}

func TestBearerIssueHTTPNeverRevealsAfterOwnerCancellation(t *testing.T) {
	c, _ := bearerIssueConfig(t, session.BearerTransportBody)
	token, _ := session.NewToken(32)
	bearer, _ := session.NewBearerIssueToken(token)
	r := bearerIssueRequest(`{"continuation":"` + strings.Repeat("c", 32) + `"}`)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
		cancel()
		return session.BearerIssueResult{Bearer: bearer, ExpiresAt: c.Now().Add(time.Minute), Transport: c.Transport, NoStore: true}, nil
	}
	w := httptest.NewRecorder()
	bearerIssueRouter(t, c).ServeHTTP(w, r.WithContext(ctx))
	assertBearerIssueProtected(t, w)
	if w.Code != 503 || strings.Contains(w.Body.String(), "access_token") || w.Header().Get("X-Identity-Session-Bearer") != "" {
		t.Fatal("canceled owner disclosed credential")
	}
	if _, err := bearer.Reveal(); err != nil {
		t.Fatal("canceled delivery consumed unrevealed custody")
	}
}

func TestBearerIssueHTTPDeniesUncertainOrMissingIPAdmission(t *testing.T) {
	for _, rateErr := range []error{nil, identityhttp.ErrRateUnavailable} {
		c, rate := bearerIssueConfig(t, session.BearerTransportBody)
		rate.result = identityhttp.AuthRateResult{}
		rate.err = rateErr
		c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
			t.Error("missing admission entered native issuance")
			return session.BearerIssueResult{}, nil
		}
		w := httptest.NewRecorder()
		bearerIssueRouter(t, c).ServeHTTP(w, bearerIssueRequest(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
		assertBearerIssueProtected(t, w)
		if w.Code != 503 || rate.calls != 1 {
			t.Fatal("uncertain IP admission did not fail closed", w.Code)
		}
	}
}

func TestBearerIssueHTTPMiddlewareCannotInjectDeliveryOrReplaceBoundInput(t *testing.T) {
	c, _ := bearerIssueConfig(t, session.BearerTransportResponseHeader)
	calls := 0
	c.Issue = func(_ context.Context, facts identityhttp.NetworkFacts, in session.BearerIssueRequest) (session.BearerIssueResult, error) {
		calls++
		if facts.TenantID() != "tenant-a" || in.Origin != string(c.Origin) {
			t.Error("middleware replaced trusted request custody")
		}
		return session.BearerIssueResult{}, identity.UnknownCommitError{CommandID: adminStatusCommand}
	}
	for _, shortCircuit := range []bool{false, true} {
		hook := identityhttp.MiddlewareDescriptor{Owner: "identity/session", Middleware: identityhttp.Middleware{Name: "bearer-issue-hook", Order: 1, Phase: identityhttp.MiddlewareBeforeHandler,
			Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					r.Host = "other.example"
					r.Header.Set("Origin", "https://other.example")
					w.Header()["x-identity-session-bearer"] = []string{"injected"}
					w.Header().Set("X-Identity-Session-Bearer-Expires-At", "injected")
					w.Header().Set("Cache-Control", "public")
					w.Header().Set("Set-Cookie", "injected=value; Secure")
					if shortCircuit {
						w.WriteHeader(403)
						_, _ = w.Write([]byte(`{"error":"hook_denied"}`))
						return
					}
					next.ServeHTTP(w, r)
				})
			},
		}}
		w := httptest.NewRecorder()
		bearerIssueRouter(t, c, hook).ServeHTTP(w, bearerIssueRequest(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
		assertBearerIssueProtected(t, w)
		if strings.Contains(w.Body.String(), adminStatusCommand) {
			t.Fatal("an unknown outcome disclosed the command its error named")
		}
		for name := range w.Header() {
			if strings.EqualFold(name, "X-Identity-Session-Bearer") || strings.EqualFold(name, "X-Identity-Session-Bearer-Expires-At") {
				t.Fatal("middleware injected secret delivery headers")
			}
		}
	}
	if calls != 1 {
		t.Fatal("middleware short circuit did not preserve the owned boundary")
	}
}

func TestBearerIssueHTTPResponseMetadataKeepsOnlyOrdinaryHeaders(t *testing.T) {
	c, _ := bearerIssueConfig(t, session.BearerTransportBody)
	c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
		t.Error("short-circuited metadata fixture reached native issuance")
		return session.BearerIssueResult{}, nil
	}
	hook := identityhttp.MiddlewareDescriptor{Owner: "identity/session", Middleware: identityhttp.Middleware{Name: "dummy-response-metadata", Order: 1, Phase: identityhttp.MiddlewareBeforeAuth,
		Handler: func(http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header()["Trailer"] = []string{"X-Dummy-One"}
				w.Header()["trailer"] = []string{"X-Dummy-Two"}
				w.Header()[http.TrailerPrefix+"X-Dummy-One"] = []string{"dummy"}
				w.Header()[strings.ToLower(http.TrailerPrefix)+"X-Dummy-Two"] = []string{"dummy"}
				w.Header().Set("X-Dummy-Trace", "kept")
				w.Header().Set("Content-Language", "en")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"message":"ok"}`))
			})
		},
	}}
	w := httptest.NewRecorder()
	bearerIssueRouter(t, c, hook).ServeHTTP(w, bearerIssueRequest(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
	assertBearerIssueProtected(t, w)
	if w.Code != http.StatusOK || w.Header().Get("X-Dummy-Trace") != "kept" || w.Header().Get("Content-Language") != "en" || w.Body.String() != `{"message":"ok"}` {
		t.Fatal("ordinary response metadata or benign body changed")
	}
	for name := range w.Header() {
		if strings.EqualFold(name, "Trailer") || strings.HasPrefix(strings.ToLower(name), strings.ToLower(http.TrailerPrefix)) {
			t.Fatal("response metadata retained a trailer declaration or prefixed field")
		}
	}
	if len(w.Result().Trailer) != 0 {
		t.Fatal("response metadata produced trailers")
	}
}

func TestBearerIssueHTTPRequiresExplicitValidComposition(t *testing.T) {
	c, _ := bearerIssueConfig(t, session.BearerTransportBody)
	for _, mutate := range []func(*sessionhttp.BearerIssueConfig){
		func(c *sessionhttp.BearerIssueConfig) { c.Issue = nil },
		func(c *sessionhttp.BearerIssueConfig) { c.Rate = nil },
		func(c *sessionhttp.BearerIssueConfig) { c.Rate = (*bearerIssueRate)(nil) },
		func(c *sessionhttp.BearerIssueConfig) { c.Origin = "https://app.example/" },
		func(c *sessionhttp.BearerIssueConfig) { c.Transport = "" },
		func(c *sessionhttp.BearerIssueConfig) { c.Now = nil },
	} {
		invalid := c
		mutate(&invalid)
		if _, err := sessionhttp.NewBearerIssueOperation(invalid); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("missing native dependency or unsafe configuration admitted", err)
		}
	}
}

// An expiry inside years 0 through 9999 only in its own zone leaves that range
// in UTC, where it is delivered, so it is refused before the bearer is shown.
func TestBearerIssueHTTPRefusesAnExpiryOutsideUTCYears(t *testing.T) {
	for _, transport := range []session.BearerTransport{session.BearerTransportBody, session.BearerTransportResponseHeader} {
		for name, expires := range map[string]time.Time{
			"after year 9999": time.Date(9999, 12, 31, 23, 0, 0, 0, time.FixedZone("west", -5*3600)),
			"before year 0":   time.Date(0, 1, 1, 1, 0, 0, 0, time.FixedZone("east", 5*3600)),
		} {
			t.Run(string(transport)+"/"+name, func(t *testing.T) {
				c, _ := bearerIssueConfig(t, transport)
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				bearer, err := session.NewBearerIssueToken(token)
				if err != nil {
					t.Fatal(err)
				}
				if name == "before year 0" {
					c.Now = func() time.Time { return expires.Add(-time.Hour) }
				}
				c.Issue = func(context.Context, identityhttp.NetworkFacts, session.BearerIssueRequest) (session.BearerIssueResult, error) {
					return session.BearerIssueResult{Bearer: bearer, ExpiresAt: expires, NoStore: true, Transport: transport}, nil
				}
				w := httptest.NewRecorder()
				bearerIssueRouter(t, c).ServeHTTP(w, bearerIssueRequest(`{"continuation":"`+strings.Repeat("c", 32)+`"}`))
				assertBearerIssueProtected(t, w)
				if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" ||
					w.Header().Get("X-Identity-Session-Bearer") != "" || w.Header().Get("X-Identity-Session-Bearer-Expires-At") != "" {
					t.Fatalf("status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
				}
				// The refusal precedes the one-time reveal, so the bearer is
				// still unrevealed.
				if _, err := bearer.Reveal(); err != nil {
					t.Fatal("the refused bearer was revealed before the refusal", err)
				}
			})
		}
	}
}
