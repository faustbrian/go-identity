package emailhttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

type addressLocaleClock struct{ now time.Time }

func (c *addressLocaleClock) Now() time.Time { return c.now }

type addressLocaleRecorder struct{ *httptest.ResponseRecorder }

func (w addressLocaleRecorder) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(w.ResponseRecorder, r)
}

type addressLocaleReader struct{ observation session.SessionObservation }

func (r addressLocaleReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return r.observation, nil
}

type addressLocaleRate struct{ *memory.Store }

func (*addressLocaleRate) Name() string { return "address-locale-test" }
func (s *addressLocaleRate) AdmitStrict(ctx context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	p := r.Policy
	r.Policy, _ = ratelimit.NewPolicy(ratelimit.PolicySpec{ID: p.ID(), Revision: p.Revision(), Algorithm: p.Algorithm(), Capacity: p.Capacity(), Period: p.Period(), Consistency: ratelimit.ConsistencyProcessLocal})
	return s.Store.AdmitStrict(ctx, r)
}

type addressLocaleOwner struct {
	err     error
	address identity.IdentifierProjection
}

func (*addressLocaleOwner) AdministrativeQueriesConfigured() bool { return true }

func (o *addressLocaleOwner) AddressGet(context.Context, email.AddressGetRequest) (email.AddressGetResult, error) {
	return email.AddressGetResult{Outcome: identity.CommitOutcomeNotCommitted, Address: o.address}, o.err
}
func (o *addressLocaleOwner) AddressList(context.Context, email.AddressListRequest) (email.AddressListResult, error) {
	return email.AddressListResult{Outcome: identity.CommitOutcomeNotCommitted, Addresses: []identity.IdentifierProjection{}}, o.err
}

func addressLocaleFixture(t *testing.T) (AddressQueryConfig, *addressLocaleOwner, *addressLocaleClock, *http.Request) {
	t.Helper()
	clock := &addressLocaleClock{now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	now := clock.now
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("identifier"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	proof := auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	record, err := session.NewSession(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: now.Add(-time.Minute), LastActivityAt: now.Add(-time.Minute), Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(addressLocaleReader{session.SessionObservation{Session: record, Current: authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	store, err := memory.New(memory.Options{MaxKeys: 64, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: &addressLocaleRate{store}, Namespace: "address-locale", Now: clock.Now, MaximumDuration: time.Second, EmergencyMaximumKeys: 64, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	owner := &addressLocaleOwner{err: identity.ForbiddenError{}}
	c := AddressQueryConfig{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}}, Sessions: sessions, Service: owner, Rate: rate, Cookie: cookie, PolicyRevision: 1, Now: clock.Now, MaximumDuration: time.Second}
	r := httptest.NewRequest(http.MethodGet, "/v1/email/address-get?addressID=address-a", nil)
	r.Host = "tenant.example"
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "198.51.100.7:1234"
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: wire})
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	return c, owner, clock, r
}

func TestAddressGetLocalizesOnlyActualAuthenticatedDenial(t *testing.T) {
	c, _, _, r := addressLocaleFixture(t)
	message := `Osoitetta "ensisijainen" ei voi lukea.`
	c.LocalizeGetDenial = func(ctx context.Context, q AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
		if _, ok := ctx.Deadline(); !ok || q.TenantID != "tenant-a" || q.UserID != "user-a" || q.Bearer.Token() != r.Cookies()[0].Value || q.AcceptLanguage != "en-US,en;q=0.9" {
			t.Fatal("localization lost original bounded request custody")
		}
		if _, ok := errors.AsType[identity.ForbiddenError](q.Cause); !ok {
			t.Fatal("original machine cause lost")
		}
		if fmt.Sprintf("%+v", q) != "emailhttp.AddressGetDenialLocalizationRequest(redacted)" {
			t.Fatal("request formatting must redact")
		}
		if _, err := json.Marshal(q); !errors.Is(err, email.ErrSensitiveSerialization) {
			t.Fatal("request serialization must reject")
		}
		return AddressGetDenialLocalization{Locale: "fi", Message: message}, nil
	}
	h, err := NewAddressGetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 2 || got["error"] != "denied" || got["message"] != message || w.Code != 403 {
		t.Fatal("localized denial changed machine response", w.Code)
	}
	if w.Header().Get("Content-Language") != "fi" || w.Header().Get("Vary") != "Accept-Language" || w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 {
		t.Fatal("localized denial lost no-store language metadata")
	}
}

func TestAddressGetLocalizationFailureRetainsOriginalDenial(t *testing.T) {
	for _, mode := range []string{"unselected", "unavailable", "empty", "missing-locale", "render-limit"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, r := addressLocaleFixture(t)
			if mode != "unselected" {
				c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
					switch mode {
					case "unavailable":
						return AddressGetDenialLocalization{}, identityhttp.ErrUnavailable
					case "missing-locale":
						return AddressGetDenialLocalization{Message: "Not available."}, nil
					case "render-limit":
						return AddressGetDenialLocalization{Locale: "fi", Message: strings.Repeat("a", 8193)}, nil
					default:
						return AddressGetDenialLocalization{}, nil
					}
				}
			}
			h, err := NewAddressGetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 403 || w.Body.String() != `{"error":"denied"}` || w.Header().Get("Content-Language") != "" {
				t.Fatal("optional localization altered existing denial", w.Code)
			}
		})
	}
}

func TestAddressGetLocalizedDenialWithholdsExpiredOrCancelledResult(t *testing.T) {
	for _, mode := range []string{"expired", "cancelled", "buffered-expiry", "buffered-body-expiry", "buffered-stream-expiry"} {
		t.Run(mode, func(t *testing.T) {
			c, _, clock, r := addressLocaleFixture(t)
			c.GetDenialLocaleHints = true
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
				if mode == "expired" {
					clock.now = clock.now.Add(21 * time.Second)
				}
				if mode == "cancelled" {
					cancel()
				}
				return AddressGetDenialLocalization{Locale: "fi", Message: "Osoitetta ei voi lukea."}, nil
			}
			var middleware []identityhttp.MiddlewareDescriptor
			if strings.HasPrefix(mode, "buffered-") {
				middleware = []identityhttp.MiddlewareDescriptor{{Owner: "extension/test", Middleware: identityhttp.Middleware{Name: "buffer", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						buffer := httptest.NewRecorder()
						next.ServeHTTP(buffer, r)
						if mode == "buffered-expiry" {
							clock.now = clock.now.Add(21 * time.Second)
						}
						for k, v := range buffer.Header() {
							w.Header()[k] = v
						}
						w.WriteHeader(buffer.Code)
						if mode == "buffered-body-expiry" {
							if flusher, ok := w.(http.Flusher); ok {
								flusher.Flush()
							}
						}
						if mode != "buffered-expiry" {
							clock.now = clock.now.Add(21 * time.Second)
						}
						if mode == "buffered-stream-expiry" {
							_, _ = io.Copy(w, struct{ io.Reader }{buffer.Body})
						} else {
							_, _ = w.Write(buffer.Body.Bytes())
						}
					})
				}}}}
			}
			h, err := newAddressQueryHandler(c, middleware, true)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			var writer http.ResponseWriter = w
			if mode == "buffered-stream-expiry" {
				writer = addressLocaleRecorder{w}
			}
			h.ServeHTTP(writer, r)
			if w.Code != 503 || w.Body.String() != `{"error":"unavailable"}` || w.Result().Header.Get("Content-Language") != "" {
				t.Fatal("expired localization disclosed saved language", w.Code)
			}
		})
	}
}

func TestAddressGetLocalizationDoesNotChangeOtherOutcomes(t *testing.T) {
	for _, mode := range []string{"pre-auth", "list", "owner-unavailable", "success"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, clock, r := addressLocaleFixture(t)
			c.GetDenialLocaleHints = true
			c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
				t.Fatal("localization ran outside actual get denial")
				return AddressGetDenialLocalization{}, nil
			}
			get, want := true, 403
			switch mode {
			case "pre-auth":
				r.Header.Del("Cookie")
			case "list":
				r.URL.Path, r.URL.RawQuery, get = "/v1/email/address-list", "", false
				r.RequestURI = r.URL.RequestURI()
			case "owner-unavailable":
				owner.err, want = identityhttp.ErrUnavailable, 503
			case "success":
				owner.err, want = nil, 200
				state := identity.IdentifierState{User: identity.User{ID: "user-a", TenantID: "tenant-a", Status: identity.StatusActive, Version: 1}, AuthorityVersion: 1, Identifiers: []identity.Identifier{{ID: "address-a", UserID: "user-a", Kind: identity.IdentifierEmail, CanonicalValue: "reader@example.test", Verified: true, Version: 1}}, Verifications: []identity.Verification{{IdentifierID: "address-a", State: identity.VerificationVerified, VerifiedAt: clock.now.Add(-time.Minute), Version: 1}}}
				var err error
				owner.address, err = identity.NewIdentifierProjection(identity.IdentifierProjectionSpec{TenantID: "tenant-a", UserID: "user-a", IdentifierID: "address-a", State: state, ObservedAt: clock.now, Values: identity.IdentifierValuesIncluded})
				if err != nil {
					t.Fatal(err)
				}
			}
			h, err := newAddressQueryHandler(c, nil, get)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || w.Header().Get("Content-Language") != "" || strings.Contains(w.Body.String(), `"message"`) {
				t.Fatal("localization changed another outcome", w.Code)
			}
		})
	}
}

func TestAddressGetLocalizationCannotSelectAdministrativeTargets(t *testing.T) {
	c, _, _, _ := addressLocaleFixture(t)
	c.AdministrativeTargets = true
	c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
		return AddressGetDenialLocalization{Locale: "fi", Message: "Osoitetta ei voi lukea."}, nil
	}
	for _, get := range []bool{false, true} {
		if h, err := newAddressQueryHandler(c, nil, get); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("localized saved language selected administrative target profile")
		}
	}
}

func TestAddressGetLocalizationWireAddsOnlySelectedForbiddenMessage(t *testing.T) {
	for _, mode := range []string{"selected", "unselected", "list"} {
		t.Run(mode, func(t *testing.T) {
			var c AddressQueryConfig
			if mode != "unselected" {
				c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
					return AddressGetDenialLocalization{}, nil
				}
			}
			var operation struct {
				Parameters []struct {
					Name string `json:"name"`
					In   string `json:"in"`
				} `json:"parameters"`
				Responses map[string]struct {
					Headers map[string]any `json:"headers"`
					Content map[string]struct {
						Schema struct {
							Properties map[string]any `json:"properties"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			}
			if err := json.Unmarshal(addressQueryWire(c, mode != "list").Definition, &operation); err != nil {
				t.Fatal(err)
			}
			languageParameter := false
			for _, parameter := range operation.Parameters {
				if parameter.Name == "Accept-Language" && parameter.In == "header" {
					languageParameter = true
				}
			}
			if languageParameter != (mode == "selected") {
				t.Fatal("language header advertised outside selected get")
			}
			for status, response := range operation.Responses {
				_, hasMessage := response.Content["application/json"].Schema.Properties["message"]
				_, hasLanguage := response.Headers["Content-Language"]
				want := mode == "selected" && status == "403"
				if hasMessage != want || hasLanguage != want {
					t.Fatal("localized schema widened another response", status)
				}
			}
		})
	}
}

func TestAddressGetDenialLocaleHintsBorrowOriginalDisplayInputs(t *testing.T) {
	for _, mode := range []string{"present", "absent", "duplicate-cookie", "owner-syntax", "maximum-hint"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, r := addressLocaleFixture(t)
			c.GetDenialLocaleHints = true
			r.Host = "tenant.example:443"
			wantExplicit, wantCookie := "fi", "opaque-locale-envelope"
			if mode == "owner-syntax" {
				wantExplicit = "not_a_language"
			}
			if mode == "maximum-hint" {
				wantExplicit = strings.Repeat("a", 64)
			}
			if mode == "absent" {
				wantExplicit, wantCookie = "", ""
			} else {
				query := r.URL.Query()
				query.Set("locale", wantExplicit)
				r.URL.RawQuery = query.Encode()
				r.AddCookie(&http.Cookie{Name: AddressLocaleCookieName, Value: wantCookie})
			}
			if mode == "duplicate-cookie" {
				r.AddCookie(&http.Cookie{Name: AddressLocaleCookieName, Value: "another-envelope"})
				wantCookie = ""
			}
			r.RequestURI = r.URL.RequestURI()
			called := false
			c.LocalizeGetDenial = func(_ context.Context, q AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
				called = true
				if q.ExplicitLocale != wantExplicit || q.LocaleCookie.Token() != wantCookie || q.Origin != identityhttp.Origin("https://tenant.example") {
					t.Fatal("display hints lost original optional custody or effective origin")
				}
				return AddressGetDenialLocalization{Locale: "fi", Message: "Osoitetta ei voi lukea."}, nil
			}
			h, err := NewAddressGetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if !called || w.Code != 403 || !strings.Contains(w.Body.String(), `"error":"denied"`) || w.Header().Get("Content-Language") != "fi" || w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 {
				t.Fatal("display hints altered the native denial or emitted credentials", w.Code)
			}
			vary := strings.Join(w.Header().Values("Vary"), ", ")
			if !strings.Contains(vary, "Accept-Language") || !strings.Contains(vary, "Cookie") {
				t.Fatal("selected display hints omitted cookie variation")
			}
		})
	}
}

func TestAddressGetDenialLocaleHintsKeepSelectedQueryGrammar(t *testing.T) {
	for _, mode := range []string{"unselected", "list", "empty", "duplicate", "oversized", "non-ascii"} {
		t.Run(mode, func(t *testing.T) {
			c, _, _, r := addressLocaleFixture(t)
			c.GetDenialLocaleHints = mode != "unselected"
			c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
				t.Fatal("invalid query reached localization")
				return AddressGetDenialLocalization{}, nil
			}
			query := r.URL.Query()
			query.Set("locale", "fi")
			get := mode != "list"
			switch mode {
			case "list":
				r.URL.Path = "/v1/email/address-list"
				query.Del("addressID")
			case "empty":
				query.Set("locale", "")
			case "duplicate":
				query.Add("locale", "en")
			case "oversized":
				query.Set("locale", strings.Repeat("a", 65))
			case "non-ascii":
				query.Set("locale", "suomi-ä")
			}
			r.URL.RawQuery, r.RequestURI = query.Encode(), ""
			r.RequestURI = r.URL.RequestURI()
			h, err := newAddressQueryHandler(c, nil, get)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 400 || w.Body.String() != `{"error":"invalid_request"}` || w.Header().Get("Vary") != "" {
				t.Fatal("optional hint widened another grammar or changed invalid input", w.Code)
			}
		})
	}
}

func TestAddressGetDenialLocaleHintsRequireLocalizerOnlyForGet(t *testing.T) {
	c, _, _, r := addressLocaleFixture(t)
	c.GetDenialLocaleHints = true
	if h, err := NewAddressGetHandler(c); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("selected get hints lack a locale owner")
	}
	h, err := NewAddressListHandler(c)
	if err != nil {
		t.Fatal("get hints prevented co-selected ordinary list", err)
	}
	r.URL.Path, r.URL.RawQuery = "/v1/email/address-list", ""
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || w.Body.String() != `{"error":"denied"}` || w.Header().Get("Vary") != "" {
		t.Fatal("co-selected list acquired localized behavior", w.Code)
	}
}

func TestAddressGetDenialLocaleHintsWireOnlySelectedSelfGet(t *testing.T) {
	for _, mode := range []string{"selected", "unselected", "list", "admin"} {
		t.Run(mode, func(t *testing.T) {
			c := AddressQueryConfig{GetDenialLocaleHints: mode != "unselected", AdministrativeTargets: mode == "admin"}
			c.LocalizeGetDenial = func(context.Context, AddressGetDenialLocalizationRequest) (AddressGetDenialLocalization, error) {
				return AddressGetDenialLocalization{}, nil
			}
			var operation struct {
				Parameters []struct {
					Name    string         `json:"name"`
					In      string         `json:"in"`
					Schema  map[string]any `json:"schema"`
					Content map[string]struct {
						Schema struct {
							Type      string `json:"type"`
							MinLength int    `json:"minLength"`
							MaxLength int    `json:"maxLength"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"parameters"`
				Responses map[string]struct {
					Headers map[string]struct {
						Description string `json:"description"`
					} `json:"headers"`
				} `json:"responses"`
			}
			if err := json.Unmarshal(addressQueryWire(c, mode != "list").Definition, &operation); err != nil {
				t.Fatal(err)
			}
			locale, cookie := false, false
			for _, p := range operation.Parameters {
				locale = locale || p.Name == "locale" && p.In == "query"
				cookie = cookie || p.Name == AddressLocaleCookieName && p.In == "cookie"
				if p.Name == AddressLocaleCookieName && p.In == "cookie" {
					schema := p.Content["text/plain"].Schema
					if len(p.Schema) != 0 || len(p.Content) != 1 || schema.Type != "string" || schema.MinLength != 1 || schema.MaxLength != 3800-len(AddressLocaleCookieName)-1 {
						t.Fatal("locale cookie wire lost portable opaque text content")
					}
				}
			}
			want := mode == "selected"
			if locale != want || cookie != want || strings.Contains(operation.Responses["403"].Headers["Vary"].Description, "Cookie") != want {
				t.Fatal("wire did not retain the selected self-get hint boundary")
			}
		})
	}
}
