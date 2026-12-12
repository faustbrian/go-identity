package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestAdminUserStatusSendsClosedNativeIntentAndPreservesResults(t *testing.T) {
	for _, action := range []string{"ban", "unban"} {
		for _, status := range []int{200, 400, 403, 409, 421, 429, 503, 302, 303, 307, 308} {
			t.Run(action+"/"+fmt.Sprint(status), func(t *testing.T) {
				var calls atomic.Int32
				var redirects int
				expires := time.Date(2027, 1, 2, 3, 4, 5, 123456000, time.UTC)
				const target identity.UserID = `tärget+with&query=?"`
				const reason = `sääntö-禁-"code"`
				const key = "Original!#$%&'*+-.^_`|~Key"
				payload := `{"commitOutcome":"committed","user":{"status":"banned","version":2},"revocation":{"status":"pending","owners":[{"owner":"session","status":"pending"}]}}`
				if status != 200 {
					payload = `{"commitOutcome":"unknown","error":"synthetic-native-outcome"}`
				}
				successors := []string{
					"__Host-identity=synthetic-unselected-successor; Path=/; HttpOnly; Secure; SameSite=Lax",
					"__Host-identity_csrf=synthetic-unselected-proof; Path=/; Secure; SameSite=Lax",
				}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					body, err := io.ReadAll(r.Body)
					var fields map[string]json.RawMessage
					var user identity.UserID
					if err != nil || json.Unmarshal(body, &fields) != nil || json.Unmarshal(fields["userID"], &user) != nil || user != target {
						t.Error("status command changed the original native target")
					}
					if action == "ban" {
						var gotReason, gotExpiry string
						if len(fields) != 3 || json.Unmarshal(fields["reason"], &gotReason) != nil || gotReason != reason || json.Unmarshal(fields["expiresAt"], &gotExpiry) != nil || gotExpiry != "2027-01-02T03:04:05.123456Z" {
							t.Error("ban changed reason/expiry or supplied a caller version")
						}
					} else {
						var version uint64
						if len(fields) != 2 || json.Unmarshal(fields["expectedVersion"], &version) != nil || version != 9 {
							t.Error("unban changed the exact version or supplied ban-only fields")
						}
					}
					if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/admin/user-"+action || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != int64(len(body)) {
						t.Error("status command changed its bounded query-free native POST")
					}
					if r.Header.Get("Origin") != "https://"+r.Host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != adminRevokeAllTestProof || len(r.Header.Values("X-CSRF-Token")) != 1 || r.Header.Get("Idempotency-Key") != key || len(r.Header.Values("Idempotency-Key")) != 1 {
						t.Error("status command changed original Origin, synchronizer or key")
					}
					cookies := r.Cookies()
					if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != adminRevokeAllTestCookie || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("X-Actor-ID") != "" || r.Header.Get("X-Tenant-ID") != "" {
						t.Error("status command changed original custody or widened authority")
					}
					for _, cookie := range successors {
						w.Header().Add("Set-Cookie", cookie)
					}
					w.Header().Set("Location", "https://"+r.Host+"/other")
					w.Header().Set("Retry-After", "7")
					w.Header().Set("X-CSRF-Token", "synthetic-unselected-response-proof")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, payload)
				}))
				t.Cleanup(server.Close)
				input := adminUserStatusServerInput(t, server)
				input.UserID, input.Reason, input.RequestKey, input.ExpiresAt = target, reason, key, &expires
				origin, _ := url.Parse(server.URL)
				standard, _ := cookiejar.New(nil)
				standard.SetCookies(origin, []*http.Cookie{
					{Name: "__Host-identity", Value: "synthetic-newer-browser-custody", Path: "/", Secure: true},
					{Name: "__Host-identity_impersonation", Value: "synthetic-child-custody", Path: "/", Secure: true},
				})
				jar := &adminRevokeAllTestJar{jar: standard}
				input.Client.Jar = jar
				input.Client.Timeout = time.Second
				input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
				transport := input.Client.Transport
				response, err := input.call(t, t.Context(), action)
				if err != nil || response == nil || response.StatusCode != status || !reflect.DeepEqual(response.Header.Values("Set-Cookie"), successors) || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-unselected-response-proof" || response.Request.Context().Err() != nil {
					t.Fatal("status helper interpreted native admission, uncertainty or response custody")
				}
				body, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(body) != payload || calls.Load() != 1 || redirects != 0 {
					t.Fatal("status helper consumed native results, retried or followed a redirect")
				}
				if jar.reads.Load() != 0 || jar.writes.Load() != 0 || input.Client.Jar != jar || input.Client.Transport != transport || input.Client.Timeout != time.Second || !expires.Equal(*input.ExpiresAt) {
					t.Fatal("status helper changed caller-owned browser, client or expiry custody")
				}
				if cookies := standard.Cookies(origin); len(cookies) != 2 || cookies[0].Value != "synthetic-newer-browser-custody" {
					t.Fatal("status response changed caller-owned browser custody")
				}
			})
		}
	}
}

func TestIdentitytestAdminUserStatusPreservesNativeBoundaryValues(t *testing.T) {
	for _, action := range []string{"ban", "unban"} {
		for _, test := range []struct {
			name string
			key  string
		}{
			{"minimum key", "x"},
			{"maximum key", strings.Repeat("K", 256)},
		} {
			t.Run(action+"/"+test.name, func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					var fields map[string]json.RawMessage
					if json.NewDecoder(r.Body).Decode(&fields) != nil || len(fields) != 2 || r.Header.Get("Idempotency-Key") != test.key {
						t.Error("status helper narrowed the key or changed the closed JSON profile")
					}
					if action == "ban" {
						var reason string
						if fields["expiresAt"] != nil || fields["expectedVersion"] != nil || json.Unmarshal(fields["reason"], &reason) != nil || reason != strings.Repeat("é", 256) {
							t.Error("indefinite ban changed its maximum reason or emitted null expiry/version")
						}
					} else {
						var version uint64
						if json.Unmarshal(fields["expectedVersion"], &version) != nil || version != ^uint64(0)-1 || fields["reason"] != nil || fields["expiresAt"] != nil {
							t.Error("unban lost its largest incrementable version or added ban-only fields")
						}
					}
					w.WriteHeader(403)
					_, _ = io.WriteString(w, `{"commitOutcome":"none","error":"denied"}`)
				}))
				t.Cleanup(server.Close)
				input := adminUserStatusServerInput(t, server)
				input.UserID, input.Reason, input.RequestKey, input.ExpectedVersion = identity.UserID(strings.Repeat("é", 64)), strings.Repeat("é", 256), test.key, ^uint64(0)-1
				response, err := input.call(t, t.Context(), action)
				if err != nil || response == nil || response.StatusCode != 403 || calls.Load() != 1 {
					t.Fatal("structurally valid native boundary did not reach server authority unchanged")
				}
				_ = response.Body.Close()
			})
		}
	}
}

func TestIdentitytestAdminUserStatusReturnsExactUnreadResponseAndUncertainIOWithoutReplay(t *testing.T) {
	origin, _ := url.Parse("https://127.0.0.1:8443")
	for _, action := range []string{"ban", "unban"} {
		for _, uncertain := range []bool{false, true} {
			t.Run(action+"/"+fmt.Sprint(uncertain), func(t *testing.T) {
				var calls int
				body := &adminRevokeAllTestBody{Reader: strings.NewReader(`{"revocation":{"status":"pending"},"commitOutcome":"unknown"}`)}
				original := &http.Response{StatusCode: 503, Header: http.Header{"Set-Cookie": {"synthetic-private-response"}}, Body: body}
				wire := []byte(`{"userID":"target","reason":"policy"}`)
				if action == "unban" {
					wire = []byte(`{"userID":"target","expectedVersion":9}`)
				}
				client := &http.Client{Transport: adminRevokeAllTestTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					if r.GetBody != nil || r.ContentLength != int64(len(wire)) || r.Header.Get("Idempotency-Key") != "Original-Status-Key" {
						t.Error("keyed status helper enabled sent-body replay or replaced original key")
					}
					_ = r.Body.Close()
					if uncertain {
						return nil, errors.New("synthetic-private-transport-detail")
					}
					original.Request = r
					return original, nil
				})}
				response, err := sendAdminUserStatus(t, t.Context(), client, origin, "/v1/admin/user-"+action, adminRevokeAllTestProof, "Original-Status-Key", http.Cookie{Name: "__Host-identity", Value: adminRevokeAllTestCookie}, wire)
				if calls != 1 {
					t.Fatal("keyed status helper retried uncertain native work")
				}
				if uncertain {
					var unavailable identity.UnavailableError
					if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), origin.String()) {
						t.Fatal("status helper turned uncertain IO into success or leaked private details")
					}
					return
				}
				if err != nil || response != original || body.reads != 0 || body.closes != 0 || response.Header.Get("Set-Cookie") != "synthetic-private-response" {
					t.Fatal("status helper transformed or consumed the original response")
				}
				_ = response.Body.Close()
			})
		}
	}
}

func TestIdentitytestAdminUserStatusRejectsInvalidCustodyBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	t.Cleanup(server.Close)
	for _, action := range []string{"ban", "unban"} {
		for _, test := range []struct {
			name   string
			change func(*adminUserStatusTestInput)
		}{
			{"no client", func(r *adminUserStatusTestInput) { r.Client = nil }},
			{"no transport", func(r *adminUserStatusTestInput) { r.Client.Transport = nil }},
			{"custom transport", func(r *adminUserStatusTestInput) { r.Client.Transport = adminRevokeAllTestTransport(nil) }},
			{"unverified TLS", func(r *adminUserStatusTestInput) {
				r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
			}},
			{"no roots", func(r *adminUserStatusTestInput) { r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
			{"foreign TLS identity", func(r *adminUserStatusTestInput) {
				r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.invalid"
			}},
			{"proxy", func(r *adminUserStatusTestInput) {
				r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
			}},
			{"foreign origin", func(r *adminUserStatusTestInput) { r.Origin = "https://example.invalid:8443" }},
			{"different loopback port", func(r *adminUserStatusTestInput) { r.Origin = "https://127.0.0.1:8444" }},
			{"origin path", func(r *adminUserStatusTestInput) { r.Origin += "/" }},
			{"origin query", func(r *adminUserStatusTestInput) { r.Origin += "?x=1" }},
			{"no fixture", func(r *adminUserStatusTestInput) { r.Session = nil }},
			{"empty fixture", func(r *adminUserStatusTestInput) { r.Session = &SessionFixture{} }},
			{"impersonation child", func(r *adminUserStatusTestInput) {
				r.Session = adminRevokeAllTestFixture(t, server.URL, "__Host-identity_impersonation", false)
			}},
			{"impersonation proof cookie", func(r *adminUserStatusTestInput) {
				r.Session = adminRevokeAllTestFixture(t, server.URL, "__Host-identity_impersonation_csrf", false)
			}},
			{"missing proof", func(r *adminUserStatusTestInput) { r.CSRF = "" }},
			{"invalid proof", func(r *adminUserStatusTestInput) { r.CSRF = "synthetic-private-invalid-proof" }},
			{"missing key", func(r *adminUserStatusTestInput) { r.RequestKey = "" }},
			{"long key", func(r *adminUserStatusTestInput) { r.RequestKey = strings.Repeat("K", 257) }},
			{"key space", func(r *adminUserStatusTestInput) { r.RequestKey = "Original Key" }},
			{"key comma", func(r *adminUserStatusTestInput) { r.RequestKey = "Original,Key" }},
			{"key control", func(r *adminUserStatusTestInput) { r.RequestKey = "Original\nKey" }},
			{"missing user", func(r *adminUserStatusTestInput) { r.UserID = "" }},
			{"long user", func(r *adminUserStatusTestInput) { r.UserID = identity.UserID(strings.Repeat("u", 129)) }},
			{"user space", func(r *adminUserStatusTestInput) { r.UserID = "target user" }},
			{"user control", func(r *adminUserStatusTestInput) { r.UserID = "target\n" }},
			{"invalid user UTF8", func(r *adminUserStatusTestInput) { r.UserID = identity.UserID(string([]byte{0xff})) }},
		} {
			t.Run(action+"/"+test.name, func(t *testing.T) {
				input := adminUserStatusServerInput(t, server)
				test.change(&input)
				response, err := input.call(t, t.Context(), action)
				var invalid identity.InvalidInputError
				if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 0 {
					t.Fatal("invalid status custody reached IO or disclosed private intent")
				}
			})
		}
		expired := adminUserStatusServerInput(t, server)
		expired.Session = adminRevokeAllTestFixture(t, server.URL, "__Host-identity", true)
		var cleaned adminUserStatusTestInput
		t.Run(action+"/fixture lifetime", func(t *testing.T) { cleaned = adminUserStatusServerInput(t, server) })
		for _, input := range []adminUserStatusTestInput{expired, cleaned} {
			response, err := input.call(t, t.Context(), action)
			var conflict identity.ConflictError
			if response != nil || !errors.As(err, &conflict) || calls.Load() != 0 {
				t.Fatal("status helper reused expired or cleaned original custody")
			}
		}
	}
}

func TestIdentitytestAdminUserStatusRejectsInvalidActionIntent(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name, action string
		change       func(*adminUserStatusTestInput)
	}{
		{"missing reason", "ban", func(r *adminUserStatusTestInput) { r.Reason = "" }},
		{"long reason", "ban", func(r *adminUserStatusTestInput) { r.Reason = strings.Repeat("r", 513) }},
		{"prose reason", "ban", func(r *adminUserStatusTestInput) { r.Reason = "not a code" }},
		{"unicode whitespace", "ban", func(r *adminUserStatusTestInput) { r.Reason = "reason\u2003code" }},
		{"reason control", "ban", func(r *adminUserStatusTestInput) { r.Reason = "reason\u0085code" }},
		{"invalid reason UTF8", "ban", func(r *adminUserStatusTestInput) { r.Reason = string([]byte{0xff}) }},
		{"explicit zero expiry", "ban", func(r *adminUserStatusTestInput) { r.ExpiresAt = new(time.Time) }},
		{"year zero", "ban", func(r *adminUserStatusTestInput) {
			value := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
			r.ExpiresAt = &value
		}},
		{"year overflow", "ban", func(r *adminUserStatusTestInput) {
			value := time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
			r.ExpiresAt = &value
		}},
		{"non-UTC expiry", "ban", func(r *adminUserStatusTestInput) {
			value := time.Date(2027, 1, 1, 0, 0, 0, 0, time.FixedZone("other", 3600))
			r.ExpiresAt = &value
		}},
		{"offset seconds", "ban", func(r *adminUserStatusTestInput) {
			value := time.Date(2027, 1, 1, 0, 0, 0, 0, time.FixedZone("other", 1))
			r.ExpiresAt = &value
		}},
		{"lossy expiry precision", "ban", func(r *adminUserStatusTestInput) {
			value := time.Date(2027, 1, 1, 0, 0, 0, 1, time.UTC)
			r.ExpiresAt = &value
		}},
		{"missing version", "unban", func(r *adminUserStatusTestInput) { r.ExpectedVersion = 0 }},
		{"nonincrementable version", "unban", func(r *adminUserStatusTestInput) { r.ExpectedVersion = ^uint64(0) }},
	} {
		t.Run(test.action+"/"+test.name, func(t *testing.T) {
			input := adminUserStatusServerInput(t, server)
			test.change(&input)
			response, err := input.call(t, t.Context(), test.action)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || invalid.Field != "admin_user_"+test.action || strings.Contains(err.Error(), "reason") || strings.Contains(err.Error(), "target") || calls.Load() != 0 {
				t.Fatal("invalid native status intent was accepted or disclosed")
			}
		})
	}
}

func TestIdentitytestAdminUserStatusRequiresTestAndContextOwnership(t *testing.T) {
	for _, action := range []string{"ban", "unban"} {
		input := adminUserStatusInput(t, "https://127.0.0.1:8443")
		var absent *testing.T
		for _, owner := range []testing.TB{nil, absent} {
			response, err := input.call(owner, t.Context(), action)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("status helper accepted absent test ownership")
			}
		}
		response, err := input.call(t, nil, action)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("status helper accepted absent context ownership")
		}
		for _, deadline := range []bool{false, true} {
			ctx, cancel := context.WithCancel(t.Context())
			want := context.Canceled
			if deadline {
				cancel()
				ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				want = context.DeadlineExceeded
			}
			cancel()
			response, err := input.call(t, ctx, action)
			if response != nil || !errors.Is(err, want) {
				t.Fatal("status helper lost the original context failure")
			}
		}
	}
}

func TestIdentitytestAdminUserStatusCleanupAndEarlierDeadlines(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	for _, action := range []string{"ban", "unban"} {
		input := adminUserStatusServerInput(t, server)
		var response *http.Response
		t.Run(action+"/helper lifetime", func(t *testing.T) {
			var err error
			response, err = input.call(t, context.Background(), action)
			if err != nil || response == nil || response.Request.Context().Err() != nil {
				t.Fatal("status response lifetime ended before caller access")
			}
			deadline, ok := response.Request.Context().Deadline()
			if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
				t.Fatal("status response lacks the shared IO bound")
			}
		})
		if response == nil || response.Request.Context().Err() == nil {
			t.Fatal("status cleanup did not cancel outstanding response IO")
		}
		if _, err := response.Body.Read(make([]byte, 1)); err == nil {
			t.Fatal("status cleanup did not close the native body")
		}
		if _, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session}); err != nil {
			t.Fatal("status cleanup invalidated the borrowed original fixture")
		}
		for _, clientDeadline := range []bool{false, true} {
			t.Run(action+"/earlier deadline "+fmt.Sprint(clientDeadline), func(t *testing.T) {
				input := adminUserStatusServerInput(t, server)
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if clientDeadline {
					input.Client.Timeout = time.Second
					ctx = t.Context()
				}
				response, err := input.call(t, ctx, action)
				if err != nil || response == nil {
					t.Fatal("bounded status request did not return native headers")
				}
				defer response.Body.Close()
				deadline, ok := response.Request.Context().Deadline()
				if !ok {
					t.Fatal("status response lacks a deadline")
				}
				if !clientDeadline {
					want, _ := ctx.Deadline()
					if !deadline.Equal(want) {
						t.Fatal("status helper extended the caller context deadline")
					}
				} else if deadline.After(time.Now().Add(time.Second)) {
					t.Fatal("status helper extended the caller client deadline")
				}
				if _, err := response.Body.Read(make([]byte, 1)); err == nil {
					t.Fatal("native status body read outlived its original bound")
				}
			})
		}
	}
}

func TestIdentitytestAdminUserStatusRequestsRedactCustody(t *testing.T) {
	input := adminUserStatusInput(t, "https://127.0.0.1:8443")
	input.Origin, input.CSRF, input.RequestKey, input.Reason, input.UserID = "synthetic-private-origin", "synthetic-private-proof", "synthetic-private-key", "synthetic-private-reason", "synthetic-private-target"
	ban := input.AdminUserBanRequest
	unban := input.unban()
	for _, value := range []any{ban, &ban, unban, &unban} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			formatted := fmt.Sprintf(format, value)
			if strings.Contains(formatted, "synthetic-private") || strings.Contains(formatted, adminRevokeAllTestCookie) {
				t.Fatal("status request formatting disclosed original custody or private intent")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("status JSON export disclosed private intent")
		}
	}
	for _, value := range []interface{ MarshalText() ([]byte, error) }{ban, unban} {
		if data, err := value.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("status text export disclosed private intent")
		}
	}
	for _, value := range []any{map[AdminUserBanRequest]int{ban: 1}, map[AdminUserUnbanRequest]int{unban: 1}} {
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("status map-key export disclosed private intent")
		}
	}
}

// Test-only pairing exercises both public typed requests through identical
// transport-custody partitions without adding a public union/mode input.
type adminUserStatusTestInput struct {
	AdminUserBanRequest
	ExpectedVersion uint64
}

func (r adminUserStatusTestInput) unban() AdminUserUnbanRequest {
	return AdminUserUnbanRequest{Client: r.Client, Origin: r.Origin, Session: r.Session, CSRF: r.CSRF, RequestKey: r.RequestKey, UserID: r.UserID, ExpectedVersion: r.ExpectedVersion}
}

func (r adminUserStatusTestInput) call(owner testing.TB, ctx context.Context, action string) (*http.Response, error) {
	if action == "ban" {
		return IdentitytestAdminUserBan(owner, ctx, r.AdminUserBanRequest)
	}
	return IdentitytestAdminUserUnban(owner, ctx, r.unban())
}

func adminUserStatusInput(t testing.TB, origin string) adminUserStatusTestInput {
	t.Helper()
	ordinary := adminRevokeAllTestRequest(t, origin)
	return adminUserStatusTestInput{
		AdminUserBanRequest: AdminUserBanRequest{Client: ordinary.Client, Origin: origin, Session: ordinary.Session, CSRF: adminRevokeAllTestProof, RequestKey: "Original-Status-Key", UserID: "target", Reason: "policy"},
		ExpectedVersion:     9,
	}
}

func adminUserStatusServerInput(t testing.TB, server *httptest.Server) adminUserStatusTestInput {
	t.Helper()
	input := adminUserStatusInput(t, server.URL)
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	input.Client = &client
	return input
}
