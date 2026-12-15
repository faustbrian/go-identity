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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const activeTeamTestID = "AQEBAQEBAQEBAQEBAQEBAQ"
const activeTeamTestCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestIdentitytestOrganizationActiveTeamSendsExactSelectionClearAndRetry(t *testing.T) {
	for _, clear := range []bool{false, true} {
		t.Run(fmt.Sprint(clear), func(t *testing.T) {
			var calls atomic.Int32
			var originalBody string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/organization/team/active-set" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != int64(len(body)) {
					t.Error("active-team request changed the exact native endpoint or bounded POST")
				}
				if r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != activeTeamTestCSRF || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "!#$%&'*+.^_`|~Az09-" || len(r.Header.Values("Idempotency-Key")) != 1 || len(r.Header.Values("X-CSRF-Token")) != 1 {
					t.Error("active-team request changed the original origin, synchronizer or HTTP-token key")
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || cookie.Value != "synthetic-active-team-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("active-team request replaced original browser custody or added authority")
				}
				var fields map[string]json.RawMessage
				if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || fields["teamID"] == nil {
					t.Error("active-team request did not contain exactly teamID")
				}
				want := `{"teamID":"` + activeTeamTestID + `"}`
				if clear {
					want = `{"teamID":null}`
				}
				if string(body) != want {
					t.Error("active-team request changed the canonical ID or explicit null intent")
				}
				if call == 1 {
					originalBody = string(body)
				} else if string(body) != originalBody {
					t.Error("caller-selected exact retry changed the original intent")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = io.WriteString(w, want)
			}))
			t.Cleanup(server.Close)
			request := activeTeamServerRequest(t, server)
			request.RequestKey = "!#$%&'*+.^_`|~Az09-"
			if clear {
				request.Selection = ClearOrganizationActiveTeamSelection()
			}
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			for range 2 {
				response, err := IdentitytestOrganizationActiveTeamSet(t, t.Context(), request)
				if err != nil || response == nil {
					t.Fatal("explicit active-team request failed", err)
				}
				body, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(body) != originalBody || response.Request.GetBody != nil || response.Header.Get("Cache-Control") != "no-store" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("active-team helper changed native selection response or enabled implicit replay")
				}
			}
			if calls.Load() != 2 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport || request.CSRF != activeTeamTestCSRF {
				t.Fatal("active-team helper retried implicitly or changed original client custody")
			}
		})
	}
}

func TestIdentitytestOrganizationActiveTeamPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 403, 404, 405, 409, 421, 429, 503, 302, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/other")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, `{"teamID":null}`)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := activeTeamServerRequest(t, server)
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := IdentitytestOrganizationActiveTeamSet(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("active-team helper read the withheld native body or interpreted the status", err)
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			originalDeadline, _ := ctx.Deadline()
			if readErr != nil || string(body) != `{"teamID":null}` || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || calls.Load() != 1 || !bounded || !deadline.Equal(originalDeadline) {
				t.Fatal("active-team helper changed response ownership, followed a redirect or extended the caller deadline")
			}
		})
	}
}

func TestIdentitytestOrganizationActiveTeamRejectsMalformedSelections(t *testing.T) {
	for _, id := range []string{"", "null", "team-id", strings.Repeat("a", 128), "AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAa", activeTeamTestID + "=", " " + activeTeamTestID} {
		selection, err := NewOrganizationActiveTeamSelection(id)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || selection != (OrganizationActiveTeamSelection{}) {
			t.Fatal("malformed or noncanonical active-team selection was accepted")
		}
	}
}

func TestIdentitytestOrganizationActiveTeamRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*OrganizationActiveTeamSetRequest)
	}{
		{"zero selection", func(r *OrganizationActiveTeamSetRequest) { r.Selection = OrganizationActiveTeamSelection{} }},
		{"no client", func(r *OrganizationActiveTeamSetRequest) { r.Client = nil }},
		{"no jar", func(r *OrganizationActiveTeamSetRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *OrganizationActiveTeamSetRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"no transport", func(r *OrganizationActiveTeamSetRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *OrganizationActiveTeamSetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *OrganizationActiveTeamSetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *OrganizationActiveTeamSetRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"HTTP", func(r *OrganizationActiveTeamSetRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"foreign origin", func(r *OrganizationActiveTeamSetRequest) { r.Origin = "https://example.invalid:8443" }},
		{"endpoint supplied as origin", func(r *OrganizationActiveTeamSetRequest) { r.Origin += "/v1/organization/active-set" }},
		{"query", func(r *OrganizationActiveTeamSetRequest) { r.Origin += "?teamID=override" }},
		{"fragment", func(r *OrganizationActiveTeamSetRequest) { r.Origin += "#private" }},
		{"no CSRF", func(r *OrganizationActiveTeamSetRequest) { r.CSRF = "" }},
		{"malformed CSRF", func(r *OrganizationActiveTeamSetRequest) { r.CSRF = "synthetic-private-invalid" }},
		{"no key", func(r *OrganizationActiveTeamSetRequest) { r.RequestKey = "" }},
		{"long key", func(r *OrganizationActiveTeamSetRequest) { r.RequestKey = strings.Repeat("a", 257) }},
		{"space in key", func(r *OrganizationActiveTeamSetRequest) { r.RequestKey = "synthetic private key" }},
		{"non-token key", func(r *OrganizationActiveTeamSetRequest) { r.RequestKey = "synthetic:key" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := activeTeamServerRequest(t, server)
			test.change(&request)
			response, err := IdentitytestOrganizationActiveTeamSet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 0 {
				t.Fatal("invalid active-team input reached IO or disclosed custody")
			}
		})
	}
}

func TestIdentitytestOrganizationActiveTeamUsesEndpointKeyGrammar(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"teamID":null}`)
	}))
	t.Cleanup(server.Close)
	for _, key := range []string{"a", strings.Repeat("a", 256)} {
		request := activeTeamServerRequest(t, server)
		request.RequestKey = key
		response, err := IdentitytestOrganizationActiveTeamSet(t, t.Context(), request)
		if err != nil || response == nil || response.Request.Header.Get("Idempotency-Key") != key {
			t.Fatal("active-team helper narrowed or changed the endpoint's 1..256-byte HTTP-token key", err)
		}
		_ = response.Body.Close()
	}
}

func TestIdentitytestOrganizationActiveTeamOwnsCleanupAndContext(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("owned response lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestOrganizationActiveTeamSet(t, context.Background(), activeTeamServerRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("active-team response lifetime ended before caller access", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("active-team response has no bounded lifetime")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel active-team response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close active-team response")
	}
	request := activeTeamServerRequest(t, server)
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestOrganizationActiveTeamSet(owner, t.Context(), request)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("active-team helper accepted absent test ownership")
		}
	}
	if response, err := IdentitytestOrganizationActiveTeamSet(t, nil, request); err == nil || response != nil {
		t.Fatal("active-team helper accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestOrganizationActiveTeamSet(t, ctx, request); !errors.Is(err, context.Canceled) || response != nil {
		t.Fatal("active-team helper lost original context failure")
	}
}

func TestIdentitytestOrganizationActiveTeamRetainsOpaqueCustody(t *testing.T) {
	selection, err := NewOrganizationActiveTeamSelection(activeTeamTestID)
	if err != nil {
		t.Fatal("valid canonical team ID rejected")
	}
	request := OrganizationActiveTeamSetRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-csrf", RequestKey: "synthetic-private-key", Selection: selection}
	for _, value := range []any{selection, request} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			text := fmt.Sprintf(verb, value)
			if strings.Contains(text, activeTeamTestID) || strings.Contains(text, "synthetic-private") || !strings.Contains(text, "REDACTED") {
				t.Fatal("active-team formatting disclosed original request custody")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("active-team value allowed implicit JSON custody export")
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("active-team value allowed implicit text custody export")
		}
	}
}

func TestIdentitytestOrganizationActiveTeamDoesNotRetryUncertainIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not create finite uncertain-response fixture")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	request := activeTeamServerRequest(t, server)
	response, err := IdentitytestOrganizationActiveTeamSet(t, t.Context(), request)
	if response != nil || err == nil || calls.Load() != 1 || strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), request.RequestKey) || strings.Contains(err.Error(), request.CSRF) {
		t.Fatal("active-team helper retried uncertain IO, reported success or disclosed request custody")
	}
}

func activeTeamServerRequest(t *testing.T, server *httptest.Server) OrganizationActiveTeamSetRequest {
	t.Helper()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	t.Cleanup(client.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("could not create isolated active-team browser")
	}
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal("invalid loopback test origin")
	}
	jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-active-team-original", Path: "/", Secure: true, HttpOnly: true}})
	client.Jar = jar
	selection, err := NewOrganizationActiveTeamSelection(activeTeamTestID)
	if err != nil {
		t.Fatal("valid canonical test team ID rejected")
	}
	return OrganizationActiveTeamSetRequest{Client: &client, Origin: server.URL, CSRF: activeTeamTestCSRF, RequestKey: "active-team-original-key", Selection: selection}
}
