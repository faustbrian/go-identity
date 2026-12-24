package phonehttp

import (
	"bytes"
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

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func signupVerifyFixture(t *testing.T) (signupVerifyDecodeConfig, *http.Request) {
	t.Helper()
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	flow, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_flow", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	deviceCookie, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	key, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	device := session.BrowserDeviceConfig{Namespace: "phone-signup-verify-test", Keys: []session.BrowserDeviceKey{key}, ActiveVersion: 1, Lifetime: time.Hour, Cookie: deviceCookie}
	codec, err := session.NewBrowserDeviceCodec(device)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := codec.Issue(context.Background(), now, "tenant-a", "https://tenant.example")
	if err != nil {
		t.Fatal(err)
	}
	header := issued.CookieHeader()
	cookies := (&http.Response{Header: http.Header{"Set-Cookie": []string{header}}}).Cookies()
	r := httptest.NewRequest(http.MethodPost, "/v1/phone/verify", strings.NewReader(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456"}`))
	r.Host, r.RemoteAddr, r.TLS = "tenant.example", "198.51.100.7:1234", &tls.ConnectionState{}
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
	r.AddCookie(cookies[0])
	c := signupVerifyDecodeConfig{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}}, Origin: "https://tenant.example", FlowCookie: flow, Device: device, Now: func() time.Time { return now }}
	return c, r
}

func body(value string) io.ReadCloser { return io.NopCloser(strings.NewReader(value)) }

func TestSignupVerifyDecodeRetainsOnlyOriginalTransportCustody(t *testing.T) {
	c, r := signupVerifyFixture(t)
	d, err := newSignupVerifyDecoder(c)
	if err != nil {
		t.Fatal(err)
	}
	in, err := d.decode(r)
	if err != nil {
		t.Fatalf("valid original transport rejected: %v", err)
	}
	if got := fmt.Sprintf("%#v", in); got != "phonehttp.signupVerifyInput(redacted)" {
		t.Fatal("transport custody escaped diagnostics")
	}
	if _, err := json.Marshal(in); err == nil {
		t.Fatal("transport custody permitted implicit export")
	}
	kind, flow, _, err := in.flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction || flow != "AQEBAQEBAQEBAQEBAQEBAQ" || in.facts.TenantID() != "tenant-a" || in.send != "AgICAgICAgICAgICAgICAg" || in.device.DeviceID() == "" {
		t.Fatal("original transport custody changed")
	}
}

func FuzzSignupVerifyClosedBody(f *testing.F) {
	for _, seed := range []string{
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456"}`,
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":null}`,
		`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"1","code":"2"}`,
		`{"number":"+358401234567","code":"123456"}`,
		strings.Repeat("[", 40),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, wire string) {
		decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 1024, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/v1/phone/verify", strings.NewReader(wire))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("A", 43)})
		bearer, _, err := decoder.CookieBearer(r, "__Host-identity_flow", identityhttp.HeaderRequired)
		if err != nil {
			t.Fatal(err)
		}
		in, err := decodeSignupVerifyBody(decoder, r, bearer)
		if err != nil {
			if in.send != "" {
				t.Fatal("rejected input retained partial custody")
			}
			return
		}
		kind, _, _, err := in.flow.Bindings()
		if err != nil || kind != otp.FlowAuthorizationPreAuthTransaction {
			t.Fatal("accepted invalid original flow")
		}
		if _, err := identity.ParseCommandID(string(in.send)); err != nil {
			t.Fatal("accepted invalid original Send")
		}
	})
}

func TestSignupVerifyDecodeRejectsReplacementAndAlternativeChannels(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"number": func(r *http.Request) {
			r.Body = http.NoBody
			r.Body = body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456","number":"+358401234567"}`)
		},
		"duplicate": func(r *http.Request) {
			r.Body = body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","flowID":"AgICAgICAgICAgICAgICAg","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456"}`)
		},
		"null": func(r *http.Request) {
			r.Body = body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":null}`)
		},
		"remember": func(r *http.Request) {
			r.Body = body(`{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456","remember":true}`)
		},
		"bearer":  func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") },
		"retry":   func(r *http.Request) { r.Header.Set("Idempotency-Key", "new-attempt") },
		"query":   func(r *http.Request) { r.URL.RawQuery = "number=other" },
		"trailer": func(r *http.Request) { r.Trailer = http.Header{"Code": []string{"123456"}} },
		"origin":  func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"host":    func(r *http.Request) { r.Host = "other.example" },
		"http":    func(r *http.Request) { r.TLS = nil },
		"device":  func(r *http.Request) { r.Header.Set("Cookie", "__Host-identity_flow="+strings.Repeat("A", 43)) },
		"duplicate-flow": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_flow", Value: strings.Repeat("B", 43)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, r := signupVerifyFixture(t)
			mutate(r)
			d, err := newSignupVerifyDecoder(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := d.decode(r); err == nil {
				t.Fatal("alternative authority accepted")
			}
		})
	}
}

func TestSignupVerifyProjectionPreservesUnknownWithoutCredentials(t *testing.T) {
	command, _ := identity.NewCommandID()
	result := otp.SigninResult{Issuance: session.IssueResult{CommandID: command, CommitOutcome: identity.CommitOutcomeUnknown}}
	out, cookie, csrf, err := projectSignupVerifyResult(context.Background(), signupVerifyExpected{TenantID: "tenant-a", SendCommandID: "AgICAgICAgICAgICAgICAg"}, result, errors.New("private phone diagnostic"))
	if err == nil || out.CommitOutcome != "unknown" || out.CommandID != command || out.Verified || cookie != "" || csrf != "" {
		t.Fatal("unknown native outcome changed or emitted credentials")
	}
}

// This constructs trusted native output only to test transport projection. It
// proves no account creation, authority or durable transaction; native PG tests
// separately own those effects.
func signupVerifyResult(t *testing.T) (signupVerifyExpected, otp.SigninResult) {
	t.Helper()
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	command, _ := identity.NewCommandID()
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	binding := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: binding("global"), Tenant: binding("tenant"), User: binding("user"), Identifier: binding("phone"), Credential: binding("credential"), SessionFamily: binding("family"), Session: binding("session"), Authorization: binding("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	token, _ := session.NewToken(32)
	key, _ := session.NewDigestKey(1, bytes.Repeat([]byte{4}, 32))
	digest, _ := token.Digest(key, "tenant-a")
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: command, SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "original-signup-challenge", AttemptID: "AQEBAQEBAQEBAQEBAQEBAQ", IdentifierID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierKind: identity.IdentifierPhone, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now, ValidUntil: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	csrf, _ := session.NewCSRFToken()
	csrfKey, _ := session.NewCSRFKey(1, bytes.Repeat([]byte{5}, 32))
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: "tenant-a", SessionID: "new-session", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithOTPAndCSRF(session.SessionSpec{SessionID: "new-session", FamilyID: "new-family", TenantID: "tenant-a", UserID: "new-user", Audience: "identity", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationOTP}, IssuedAt: now, LastActivityAt: now}, metadata, state)
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	cookie, err := policy.Attributes(remember, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := otp.NewSigninRecovery(otp.SigninRecoveryBindings{SendCommandID: "AgICAgICAgICAgICAgICAg", Attempt: otp.AttemptRecoveryIdentity{CommandID: command, TenantID: "tenant-a", AttemptID: "AQEBAQEBAQEBAQEBAQEBAQ", Fingerprint: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", FingerprintKeyVersion: 1}, ExpectedVersion: 1, DigestKeyVersion: 1, ScopeDigest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	return signupVerifyExpected{TenantID: "tenant-a", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "original-signup-challenge", Audience: "identity", Cookie: policy, Now: now}, otp.SigninResult{SessionID: "new-session", Issuance: session.IssueResult{CommandID: command, CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: token, Cookie: cookie}, CSRFToken: csrf, Recovery: recovery}
}

func TestSignupVerifyProjectionDeliversOnlyFreshKnownNativeCommit(t *testing.T) {
	expected, native := signupVerifyResult(t)
	out, cookie, csrf, err := projectSignupVerifyResult(context.Background(), expected, native, nil)
	if err != nil || !out.Verified || cookie == "" || csrf == "" {
		t.Fatal("fresh native signup result withheld")
	}
	if !strings.Contains(cookie, "__Host-identity_session=") || !strings.Contains(cookie, "Secure") || !strings.Contains(cookie, "HttpOnly") {
		t.Fatal("native credential delivery changed cookie security")
	}
	if _, _, _, err := projectSignupVerifyResult(context.Background(), expected, native, nil); err == nil {
		t.Fatal("one-shot native credentials revealed twice")
	}
}

func TestSignupVerifyProjectionWithholdsNonOriginalOrAmbiguousCredentials(t *testing.T) {
	for name, mutate := range map[string]func(*signupVerifyExpected, *otp.SigninResult){
		"tenant": func(e *signupVerifyExpected, _ *otp.SigninResult) { e.TenantID = "other" },
		"send":   func(e *signupVerifyExpected, _ *otp.SigninResult) { e.SendCommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"challenge": func(e *signupVerifyExpected, _ *otp.SigninResult) {
			e.ChallengeID = "different-signup-challenge"
		},
		"audience": func(e *signupVerifyExpected, _ *otp.SigninResult) { e.Audience = "other" },
		"unknown": func(_ *signupVerifyExpected, n *otp.SigninResult) {
			n.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
		},
		"replay":       func(_ *signupVerifyExpected, n *otp.SigninResult) { n.Issuance.Replayed = true },
		"no-recovery":  func(_ *signupVerifyExpected, n *otp.SigninResult) { n.Recovery = otp.SigninRecovery{} },
		"raw-cookie":   func(_ *signupVerifyExpected, n *otp.SigninResult) { n.Issuance.Cookie.Value = "replacement" },
		"cookie-scope": func(_ *signupVerifyExpected, n *otp.SigninResult) { n.Issuance.Cookie.Path = "/other" },
		"expired":      func(e *signupVerifyExpected, _ *otp.SigninResult) { e.Now = e.Now.Add(2 * time.Hour) },
		// The database stamped the session; this host may trail it by up to
		// identity.MaximumStampLead, but not further.
		"future": func(e *signupVerifyExpected, _ *otp.SigninResult) {
			e.Now = e.Now.Add(-identity.MaximumStampLead - time.Second)
		},
		"session": func(_ *signupVerifyExpected, n *otp.SigninResult) { n.SessionID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			e, n := signupVerifyResult(t)
			mutate(&e, &n)
			out, cookie, csrf, err := projectSignupVerifyResult(context.Background(), e, n, nil)
			if err == nil || out.Verified || cookie != "" || csrf != "" {
				t.Fatal("untrusted native output emitted credentials")
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		e, n := signupVerifyResult(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		out, cookie, csrf, err := projectSignupVerifyResult(ctx, e, n, nil)
		if err == nil || out.Verified || cookie != "" || csrf != "" {
			t.Fatal("cancelled result emitted credentials")
		}
	})
}
