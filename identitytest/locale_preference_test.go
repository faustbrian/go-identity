package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const localePreferenceProof = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
const localePreferenceCommand identity.CommandID = "AAAAAAAAAAAAAAAAAAAAAQ"

func TestIdentitytestLocalePreferenceExactWireAndExplicitOriginalReplay(t *testing.T) {
	for _, intent := range []struct {
		locale   string
		notice   uint64
		expected uint64
	}{
		{"fi-FI", 7, 0},
		{"zh-Hant-TW", ^uint64(0), ^uint64(0) - 1},
		// Native owns canonicalization/support; the transport must not normalize.
		{"EN-us", 1, 9007199254740993},
		{strings.Repeat("a", 64), 1, 1},
	} {
		t.Run(intent.locale, func(t *testing.T) {
			var calls atomic.Int32
			var originalBody string
			request := localePreferenceRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				proof := localePreferenceProof
				if call == 2 {
					proof = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
				}
				assertLocalePreferenceEnvelope(t, r, true, true, proof)
				body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
				want := fmt.Sprintf(`{"locale":%q,"noticeVersion":"%d","expectedVersion":"%d"}`, intent.locale, intent.notice, intent.expected)
				if err != nil || string(body) != want || r.ContentLength != int64(len(body)) {
					t.Error("PUT changed the closed original locale intent or decimal-string versions")
				}
				if call == 1 {
					originalBody = string(body)
				} else if string(body) != originalBody {
					t.Error("explicit replay changed original intent")
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
				_, _ = io.WriteString(w, `{"locale":"fi-FI","noticeVersion":"7","version":"1"}`)
			}))
			request.Locale, request.NoticeVersion, request.ExpectedVersion = intent.locale, intent.notice, intent.expected
			for range 2 {
				response, err := identitytest.IdentitytestLocalePreferenceSet(t, t.Context(), request)
				if err != nil || response == nil || response.Request.GetBody != nil {
					t.Fatal("original PUT failed or became automatically replayable", err)
				}
				_ = response.Body.Close()
				request.CSRF = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
			}
			if calls.Load() != 2 {
				t.Fatal("helper performed extra reads, retries or replays")
			}
		})
	}
}

func TestIdentitytestLocalePreferencePreservesUnreadNativeResponses(t *testing.T) {
	for _, set := range []bool{false, true} {
		for _, outcome := range []struct {
			name   string
			status int
			body   string
		}{
			{"stored", 200, `{"locale":"fi-FI","noticeVersion":"18446744073709551615","version":"9007199254740993"}`},
			{"absent", 404, `{"error":"preference_absent"}`},
			{"denied", 403, `{"error":"denied"}`},
			{"invalid", 400, `{"error":"invalid_request"}`},
			{"conflict", 409, `{"error":"conflict"}`},
			{"unknown", 503, `{"error":"outcome_unknown"}`},
			{"rate", 429, `{"error":"rate_limited"}`},
			{"redirect", 307, `{"native":"redirect"}`},
		} {
			t.Run(fmt.Sprintf("set=%t/%s", set, outcome.name), func(t *testing.T) {
				release := make(chan struct{})
				var calls atomic.Int32
				request := localePreferenceRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					assertLocalePreferenceEnvelope(t, r, set, true, localePreferenceProof)
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Retry-After", "7")
					w.Header().Set("X-Native-Outcome", "retained")
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
					w.WriteHeader(outcome.status)
					w.(http.Flusher).Flush()
					select {
					case <-release:
						_, _ = io.WriteString(w, outcome.body)
					case <-r.Context().Done():
					}
				}))
				ambient := &organizationCreateObservedJar{}
				request.Client.Jar = ambient
				originalTransport, originalJar := request.Client.Transport, request.Client.Jar
				request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
					t.Error("helper invoked caller redirect policy")
					return nil
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				response, err := callLocalePreference(t, ctx, request, set)
				close(release)
				if err != nil || response == nil {
					t.Fatal("helper consumed unavailable native body before handoff", err)
				}
				defer response.Body.Close()
				body, readErr := io.ReadAll(response.Body)
				if readErr != nil || string(body) != outcome.body || response.StatusCode != outcome.status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("helper consumed, translated or rebuilt the original verified TLS response")
				}
				if response.Header.Get("Location") != "https://foreign.invalid/private" || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 {
					t.Fatal("helper changed native response headers or cookies")
				}
				deadline, bounded := response.Request.Context().Deadline()
				wantDeadline, _ := ctx.Deadline()
				if !bounded || !deadline.Equal(wantDeadline) || response.Request.GetBody != nil || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
					t.Fatal("helper changed caller custody, followed a redirect or automatically retried")
				}
			})
		}
	}
}

func TestIdentitytestLocalePreferenceAnonymousNativeDenial(t *testing.T) {
	for _, set := range []bool{false, true} {
		t.Run(fmt.Sprint(set), func(t *testing.T) {
			var calls atomic.Int32
			request := localePreferenceRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertLocalePreferenceEnvelope(t, r, set, false, localePreferenceProof)
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"denied"}`)
			}))
			request.Session = nil
			response, err := callLocalePreference(t, t.Context(), request, set)
			if err != nil || response == nil {
				t.Fatal("anonymous probe did not return native denial", err)
			}
			defer response.Body.Close()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != `{"error":"denied"}` || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
				t.Fatal("anonymous probe translated native denial or selected ambient authority")
			}
		})
	}
}

func TestIdentitytestLocalePreferenceRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	for _, set := range []bool{false, true} {
		for _, scenario := range []struct {
			name   string
			change func(*identitytest.LocalePreferenceSetRequest)
		}{
			{"unadopted session", func(r *identitytest.LocalePreferenceSetRequest) { r.Session = new(identitytest.SessionFixture) }},
			{"foreign cookie origin", func(r *identitytest.LocalePreferenceSetRequest) { r.Origin = "https://127.0.0.1:1" }},
			{"foreign host", func(r *identitytest.LocalePreferenceSetRequest) { r.Origin = "https://private.invalid:443" }},
			{"HTTP origin", func(r *identitytest.LocalePreferenceSetRequest) {
				r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
			}},
			{"origin path", func(r *identitytest.LocalePreferenceSetRequest) { r.Origin += "/" }},
			{"origin query", func(r *identitytest.LocalePreferenceSetRequest) { r.Origin += "?locale=fi" }},
			{"missing client", func(r *identitytest.LocalePreferenceSetRequest) { r.Client = nil }},
			{"unverified TLS", func(r *identitytest.LocalePreferenceSetRequest) {
				r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
			}},
			{"HTTP2 opt-in", func(r *identitytest.LocalePreferenceSetRequest) {
				r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
			}},
		} {
			t.Run(fmt.Sprintf("set=%t/%s", set, scenario.name), func(t *testing.T) {
				var calls atomic.Int32
				request := localePreferenceRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
				scenario.change(&request)
				response, err := callLocalePreference(t, t.Context(), request, set)
				if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
					t.Fatal("invalid read transport or cookie custody reached network")
				}
			})
		}
	}
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.LocalePreferenceSetRequest)
	}{
		{"missing proof", func(r *identitytest.LocalePreferenceSetRequest) { r.CSRF = "" }},
		{"malformed proof", func(r *identitytest.LocalePreferenceSetRequest) { r.CSRF = "private-proof\r\n" }},
		{"missing command", func(r *identitytest.LocalePreferenceSetRequest) { r.CommandID = "" }},
		{"zero command", func(r *identitytest.LocalePreferenceSetRequest) { r.CommandID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"padded command", func(r *identitytest.LocalePreferenceSetRequest) { r.CommandID += "==" }},
		{"noncanonical command", func(r *identitytest.LocalePreferenceSetRequest) { r.CommandID = "AAAAAAAAAAAAAAAAAAAAAR" }},
		{"empty locale", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = "" }},
		{"long locale", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = strings.Repeat("a", 65) }},
		{"locale whitespace", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = " fi-FI" }},
		{"locale separator", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = "fi_FI" }},
		{"locale duplicate hyphen", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = "fi--FI" }},
		{"locale leading hyphen", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = "-fi" }},
		{"locale trailing hyphen", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = "fi-" }},
		{"locale non ASCII", func(r *identitytest.LocalePreferenceSetRequest) { r.Locale = "fï" }},
		{"zero notice", func(r *identitytest.LocalePreferenceSetRequest) { r.NoticeVersion = 0 }},
		{"exhausted version", func(r *identitytest.LocalePreferenceSetRequest) { r.ExpectedVersion = ^uint64(0) }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			request := localePreferenceRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			scenario.change(&request)
			response, err := identitytest.IdentitytestLocalePreferenceSet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid locale intent reached network or escaped in an error")
			}
		})
	}
}

func TestIdentitytestLocalePreferenceLifetimeAndCancellation(t *testing.T) {
	for _, set := range []bool{false, true} {
		t.Run(fmt.Sprint(set), func(t *testing.T) {
			for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
				if response, err := callLocalePreference(owner, context.Background(), identitytest.LocalePreferenceSetRequest{}, set); response != nil || err == nil {
					t.Fatal("helper accepted absent lifecycle owner")
				}
			}
			if response, err := callLocalePreference(t, nil, identitytest.LocalePreferenceSetRequest{}, set); response != nil || err == nil {
				t.Fatal("helper accepted absent context")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if response, err := callLocalePreference(t, ctx, identitytest.LocalePreferenceSetRequest{}, set); response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("helper lost original cancellation")
			}
			request := localePreferenceRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			var response *http.Response
			t.Run("response lifetime", func(t *testing.T) {
				var err error
				response, err = callLocalePreference(t, context.Background(), request, set)
				if err != nil || response == nil || response.Request.Context().Err() != nil {
					t.Fatal("helper canceled caller-owned body before handoff", err)
				}
				deadline, bounded := response.Request.Context().Deadline()
				if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
					t.Fatal("helper failed to bound response IO")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("cleanup failed to cancel response IO")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("cleanup failed to close response body")
			}
		})
	}
}

func TestIdentitytestLocalePreferenceInFlightCancellationAndNoAutomaticReplay(t *testing.T) {
	for _, set := range []bool{false, true} {
		for _, mode := range []string{"context", "client timeout", "transport failure"} {
			t.Run(fmt.Sprintf("set=%t/%s", set, mode), func(t *testing.T) {
				var calls atomic.Int32
				request := localePreferenceRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if mode == "transport failure" {
						connection, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error("cannot exercise uncertain native transport result")
							return
						}
						_ = connection.Close()
						return
					}
					// Consume the request before waiting, so server cancellation is
					// observable even for a PUT carrying an outstanding body.
					_, _ = io.Copy(io.Discard, r.Body)
					<-r.Context().Done()
				}))
				ctx := t.Context()
				if mode == "context" {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
					defer cancel()
				} else if mode == "client timeout" {
					request.Client.Timeout = 200 * time.Millisecond
				}
				response, err := callLocalePreference(t, ctx, request, set)
				if response != nil || err == nil || calls.Load() != 1 {
					t.Fatal("helper lost cancellation, retried automatically or fabricated a response")
				}
				if mode == "context" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("helper lost original context deadline")
				}
				if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), string(request.CommandID)) || strings.Contains(err.Error(), request.CSRF) || strings.Contains(err.Error(), "synthetic") {
					t.Fatal("helper error exposed borrowed credentials or private transport details")
				}
			})
		}
	}
}

func TestIdentitytestLocalePreferenceRequestsRedactCustody(t *testing.T) {
	get := identitytest.LocalePreferenceGetRequest{Origin: "private-origin", Session: new(identitytest.SessionFixture)}
	set := identitytest.LocalePreferenceSetRequest{Origin: "private-origin", Session: get.Session, CSRF: "private-proof", CommandID: "private-command", Locale: "private-locale", NoticeVersion: 7, ExpectedVersion: 3}
	for _, test := range []struct {
		request interface {
			MarshalJSON() ([]byte, error)
			MarshalText() ([]byte, error)
		}
		redacted string
	}{
		{get, "identitytest.LocalePreferenceGetRequest([REDACTED])"},
		{set, "identitytest.LocalePreferenceSetRequest([REDACTED])"},
	} {
		for _, printed := range []string{fmt.Sprint(test.request), fmt.Sprintf("%+v", test.request), fmt.Sprintf("%#v", test.request)} {
			if printed != test.redacted {
				t.Fatal("request formatting traversed borrowed custody")
			}
		}
		if data, err := json.Marshal(test.request); err == nil || len(data) != 0 {
			t.Fatal("request allowed implicit JSON export")
		}
		if data, err := test.request.MarshalText(); err == nil || len(data) != 0 {
			t.Fatal("request allowed implicit textual export")
		}
	}
}

func localePreferenceRequest(t *testing.T, handler http.Handler) identitytest.LocalePreferenceSetRequest {
	t.Helper()
	// This real TLS protocol fixture proves cookie transport, not Reference
	// authentication. The primary-owned Reference consumer proves native signin.
	base := inventoryRequest(t, handler)
	return identitytest.LocalePreferenceSetRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: localePreferenceProof, CommandID: localePreferenceCommand, Locale: "fi-FI", NoticeVersion: 7, ExpectedVersion: 0}
}

func callLocalePreference(owner testing.TB, ctx context.Context, req identitytest.LocalePreferenceSetRequest, set bool) (*http.Response, error) {
	if set {
		return identitytest.IdentitytestLocalePreferenceSet(owner, ctx, req)
	}
	return identitytest.IdentitytestLocalePreferenceGet(owner, ctx, identitytest.LocalePreferenceGetRequest{Client: req.Client, Origin: req.Origin, Session: req.Session})
}

func assertLocalePreferenceEnvelope(t *testing.T, r *http.Request, set, authenticated bool, proof string) {
	t.Helper()
	if r.URL.Path != "/v1/i18n/preference" || r.URL.EscapedPath() != "/v1/i18n/preference" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.ProtoMajor != 1 {
		t.Error("helper changed the exact native route or added alternate authority")
	}
	if authenticated {
		cookie, err := r.Cookie("__Host-identity")
		if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
			t.Error("helper changed the original ordinary cookie or selected ambient authority")
		}
	} else if len(r.Cookies()) != 0 {
		t.Error("anonymous probe acquired ambient cookie authority")
	}
	if set {
		if r.Method != http.MethodPut || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != proof || r.Header.Get("Idempotency-Key") != string(localePreferenceCommand) || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
			t.Error("PUT changed original Origin, synchronizer or command custody")
		}
	} else {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 || r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != "" || r.Header.Get("Origin") != "" || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Error("GET gained a body, Origin, proof or command")
		}
	}
}
