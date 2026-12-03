package identitytest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceConsumerRequiresExactSelectedSigninPath(t *testing.T) {
	for _, selected := range []referenceDriverSigninProfile{referenceDriverPasswordSignin, referenceDriverEmailOTPSignin} {
		path, err := referenceDriverSigninPath(selected)
		if err != nil {
			t.Fatal("supported signin profile missing its exact path")
		}
		for _, route := range []string{"/v1/password/signin", "/v1/otp/signin", "/v1/otp/signin/recover", "/v1/password/signin/recover", "/v1/otp/send", "/v1/otp/%73ignin", path + "?", path + "?token=private"} {
			request, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:8443"+route, nil)
			if err != nil {
				t.Fatal("synthetic route request could not be constructed")
			}
			if referenceConsumerSigninRequestMatches(request, selected) != (route == path) {
				t.Fatal("consumer did not require the exact route of its selected signin profile")
			}
		}
		request, err := http.NewRequest(http.MethodGet, "https://127.0.0.1:8443"+path, nil)
		if err != nil || referenceConsumerSigninRequestMatches(request, selected) {
			t.Fatal("consumer accepted a non-POST signin response")
		}
		request, err = http.NewRequest(http.MethodPost, "http://127.0.0.1:8443"+path, nil)
		if err != nil || referenceConsumerSigninRequestMatches(request, selected) {
			t.Fatal("consumer accepted a non-HTTPS signin response")
		}
	}
	if referenceConsumerSigninRequestMatches(nil, referenceDriverPasswordSignin) {
		t.Fatal("consumer accepted an absent original request")
	}
	request, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:8443/v1/password/signin", nil)
	if err != nil || referenceConsumerSigninRequestMatches(request, referenceDriverSigninProfile(255)) {
		t.Fatal("consumer accepted an unsupported signin profile")
	}
}

func TestReferenceConsumerSigninFailureDiagnosticsAreFinite(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{`{"error":"unavailable"}`, "unavailable"},
		{`{"error":"origin_denied"}`, "origin_denied"},
		{`{"error":"invalid_request"}`, "invalid_request"},
		{`{"error":"private-credential-or-recipient"}`, "unclassified"},
		{`{"error":""}`, "unclassified"},
		{`{invalid private body`, "unclassified"},
	} {
		response := &http.Response{Header: make(http.Header), Body: io.NopCloser(strings.NewReader(test.body))}
		response.Header.Set("Content-Type", "application/json")
		response.Header.Set("Cache-Control", "no-store")
		response.Header.Set("X-Content-Type-Options", "nosniff")
		if got := referenceConsumerSigninFailureKind(response); got != test.want {
			t.Fatal("signin diagnostics did not retain only a finite allowed public error kind")
		}
	}
}

// referenceCookieConsumerInput is supplied by an external consumer that has
// already driven real Reference signup, delivered verification and its selected
// password or email OTP signin. Signin is the untouched *http.Response returned
// by Client's verified TLS transport, with Body still open. No field accepts a
// fabricated session token or a response reconstructed from cookies. ExpectedUserID comes from the
// public verification-confirm response, never a private database query.
//
// Client and its transport remain caller-owned; the assertion copies the client
// before replacing its jar and redirect policy. The runner must keep the real
// Reference graph alive until this test's cleanup finishes. This finite profile
// selects ordinary cookie-session GET/signout, without account sets or hints.
type referenceCookieConsumerInput struct {
	Signin           *http.Response
	Client           *http.Client
	CookiePolicy     session.CookiePolicy
	ExpectedTenantID identity.TenantID
	ExpectedUserID   identity.UserID
	SigninProfile    referenceDriverSigninProfile
}

// These are assertion-only projections of the public JSON fields in
// http/password.SigninResponse, http/otp.SigninResponse and
// http/session.GetResponse/SignOutResponse.
// Keeping projections here introduces no HTTP-module dependency or alternate
// workflow. The owning HTTP types remain authoritative.
type referenceSigninProjection struct {
	SignedIn          bool               `json:"signedIn"`
	CommandID         identity.CommandID `json:"commandID"`
	SessionID         string             `json:"sessionID"`
	CommitOutcome     string             `json:"commitOutcome"`
	ChallengeRequired bool               `json:"challengeRequired"`
	Error             string             `json:"error"`
}

type referenceSessionProjection struct {
	Authenticated bool `json:"authenticated"`
	Principal     *struct {
		TenantID identity.TenantID `json:"tenantID"`
		UserID   identity.UserID   `json:"userID"`
	} `json:"principal"`
	Session *struct {
		ID string `json:"id"`
	} `json:"session"`
}

type referenceSignoutProjection struct {
	SignedOut     bool               `json:"signedOut"`
	CommandID     identity.CommandID `json:"commandID"`
	CommitOutcome string             `json:"commitOutcome"`
	Error         string             `json:"error"`
}

// assertReferenceCookieConsumer proves adoption against a running real graph.
// TestReferenceCookieConsumerLoopback invokes it with a genuine HTTPS response.
// A successful unit/race run that does not invoke this assertion is not genuine
// Reference consumer evidence. No Reference package imports this toolkit.
func assertReferenceCookieConsumer(t testing.TB, ctx context.Context, in referenceCookieConsumerInput) {
	t.Helper()
	if ctx == nil || in.Client == nil || in.Signin == nil || in.ExpectedTenantID == "" || in.ExpectedUserID == "" {
		t.Fatal("real Reference consumer inputs are required")
	}
	// The existing baseline consumer uses an eight-second client budget
	// (cmd/identity-baseline/exercise.go). Keeping that bound also bounds reads
	// of the already acquired original response body, not only new requests.
	if in.Client.Timeout <= 0 || in.Client.Timeout > 8*time.Second {
		t.Fatal("the original signin client must have a positive timeout of at most eight seconds")
	}
	response := in.Signin
	if response.Body == nil {
		t.Fatal("original signin response body is required")
	}
	// Close immediately on every validation failure, even before adoption.
	defer response.Body.Close()
	if response.Request == nil || response.Request.URL == nil || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("original signin did not use a verified TLS connection")
	}
	u := response.Request.URL
	if !referenceConsumerSigninRequestMatches(response.Request, in.SigninProfile) {
		t.Fatal("original response did not come from the exact selected signin route")
	}
	origin := url.URL{Scheme: "https", Host: u.Host, Path: "/"}
	if response.Request.Header.Get("Origin") != "https://"+u.Host {
		t.Fatal("original signin did not retain the selected HTTPS origin")
	}
	if response.StatusCode != http.StatusOK {
		t.Fatalf("original signin failed: status=%d error=%s", response.StatusCode, referenceConsumerSigninFailureKind(response))
	}
	// This proof uses a normal verifying TLS transport, not a RoundTripper that
	// manufactures owner responses. The actual provider-I/O fake belongs only to
	// the upstream HIBP transport, never to this consumer's authentication path.
	if in.Client.Transport != nil {
		transport, ok := in.Client.Transport.(*http.Transport)
		if !ok || transport == nil || (transport.TLSClientConfig != nil && transport.TLSClientConfig.InsecureSkipVerify) {
			t.Fatal("consumer requires a standard verifying TLS transport")
		}
	}
	var signed referenceSigninProjection
	if err := readReferenceConsumerJSON(response, &signed); err != nil {
		t.Fatal("original signin response could not be decoded safely")
	}
	if !signed.SignedIn || signed.CommitOutcome != "committed" || signed.CommandID == "" || signed.SessionID == "" || signed.ChallengeRequired || signed.Error != "" || len(response.Cookies()) != 1 {
		t.Fatal("original signin did not deliver one freshly committed ordinary session")
	}
	csrf := response.Header.Get("X-CSRF-Token")
	if csrf == "" {
		t.Fatal("original signin did not deliver its native synchronizer")
	}

	fixture, err := identitytest.NewSessionFixture(t, response, in.CookiePolicy)
	if err != nil {
		t.Fatal("original Reference response adoption failed")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	result, err := identitytest.IdentitytestCookies(bounded, identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal("original Reference cookie jar construction failed")
	}
	client := *in.Client
	client.Jar = result.Jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// A failed assertion must not leave the real session active merely because
	// normal execution did not reach logout. Attempt native cleanup once; an
	// ambiguous/failed logout is reported, never retried with a replacement ID.
	logoutAttempted := false
	logout := func(ctx context.Context) error {
		logoutAttempted = true
		return signoutReferenceCookieConsumer(ctx, &client, origin, csrf, in.CookiePolicy)
	}
	t.Cleanup(func() {
		if logoutAttempted {
			return
		}
		cleanup, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		if err := logout(cleanup); err != nil {
			t.Error("native Reference session cleanup was not confirmed")
		}
	})

	request, err := http.NewRequestWithContext(bounded, http.MethodGet, origin.String()+"v1/session/get", nil)
	if err != nil {
		t.Fatal("session read request construction failed")
	}
	// No AddCookie or credential header: the adopted jar is the only credential
	// source for this actual Reference request.
	readResponse, err := client.Do(request)
	if err != nil {
		t.Fatal("actual Reference session read failed")
	}
	var current referenceSessionProjection
	if err := readReferenceConsumerJSON(readResponse, &current); err != nil || readResponse.StatusCode != http.StatusOK || len(readResponse.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("actual Reference session read response was invalid")
	}
	if !current.Authenticated || current.Principal == nil || current.Session == nil || current.Principal.TenantID != in.ExpectedTenantID || current.Principal.UserID != in.ExpectedUserID || current.Session.ID != signed.SessionID {
		t.Fatal("adopted original cookie did not authenticate the exact expected session and principal")
	}

	assertReferenceCookieNotDeliveredToAnotherOrigin(t, bounded, result.Jar, origin)
	if err := logout(bounded); err != nil {
		t.Fatal("native Reference signout was not confirmed")
	}
	if len(result.Jar.Cookies(&origin)) != 0 {
		t.Fatal("native signout did not clear the adopted client cookie")
	}
}

func referenceConsumerSigninRequestMatches(request *http.Request, profile referenceDriverSigninProfile) bool {
	path, err := referenceDriverSigninPath(profile)
	if err != nil || request == nil || request.URL == nil {
		return false
	}
	u := request.URL
	if request.Method != http.MethodPost || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return false
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return false
	}
	return u.Path == path
}

func referenceConsumerSigninFailureKind(response *http.Response) string {
	var failure struct {
		Error string `json:"error"`
	}
	if readReferenceConsumerJSON(response, &failure) != nil {
		return "unclassified"
	}
	// These are the finite public failure kinds in http/otp/wire.go and
	// http/password/signin.go, never arbitrary server or credential text.
	switch failure.Error {
	case "invalid_request", "origin_denied", "https_required", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "denied", "conflict", "in_progress":
		return failure.Error
	default:
		return "unclassified"
	}
}

func assertReferenceCookieNotDeliveredToAnotherOrigin(t testing.TB, ctx context.Context, jar identitytest.CookieJar, original url.URL) {
	t.Helper()
	// This server is only a credential-leak probe. It does not stand in for the
	// Reference handler, signin, session authority or any provider decision.
	probe := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/cookie-custody" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(probe.Close)
	probeURL, err := url.Parse(probe.URL)
	if err != nil || strings.EqualFold(probeURL.Host, original.Host) {
		t.Fatal("probe did not select another HTTPS origin")
	}
	client := probe.Client()
	t.Cleanup(client.CloseIdleConnections)
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.URL+"/cookie-custody", nil)
	if err != nil {
		t.Fatal("cross-origin probe request construction failed")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("cross-origin TLS request failed")
	}
	closed := response.Body.Close()
	if closed != nil || response.StatusCode != http.StatusNoContent {
		t.Fatal("another HTTPS origin received credentials or the probe failed")
	}
}

func signoutReferenceCookieConsumer(ctx context.Context, client *http.Client, origin url.URL, csrf string, policy session.CookiePolicy) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"v1/session/signout", bytes.NewBufferString("{}"))
	if err != nil {
		return errReferenceCookieConsumer
	}
	request.Header.Set("Origin", "https://"+origin.Host)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	response, err := client.Do(request)
	if err != nil {
		return errReferenceCookieConsumer
	}
	var logout referenceSignoutProjection
	if readReferenceConsumerJSON(response, &logout) != nil || response.StatusCode != http.StatusOK || !logout.SignedOut || logout.CommitOutcome != "committed" || logout.CommandID == "" || logout.Error != "" {
		return errReferenceCookieConsumer
	}
	want, err := policy.DeletionAttributes()
	cookies := response.Cookies()
	if err != nil || len(cookies) != 1 {
		return errReferenceCookieConsumer
	}
	got := cookies[0]
	if got.Name != want.Name || got.Value != "" || got.Path != want.Path || got.Domain != "" || got.Secure != want.Secure || got.HttpOnly != want.HttpOnly || got.SameSite != want.SameSite || got.Partitioned || got.MaxAge != want.MaxAge || !got.Expires.Equal(want.Expires) {
		return errReferenceCookieConsumer
	}
	return nil
}

var errReferenceCookieConsumer = errors.New("Reference cookie consumer assertion failed")

func readReferenceConsumerJSON(response *http.Response, target any) error {
	if response == nil || response.Body == nil {
		return errReferenceCookieConsumer
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
		return errReferenceCookieConsumer
	}
	// The existing Reference baseline consumer bounds every JSON response at
	// 16384 bytes (cmd/identity-baseline/exercise.go); do not retain larger bodies.
	data, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	closed := response.Body.Close()
	if err != nil || closed != nil || len(data) > 16384 || json.Unmarshal(data, target) != nil {
		return errReferenceCookieConsumer
	}
	return nil
}
