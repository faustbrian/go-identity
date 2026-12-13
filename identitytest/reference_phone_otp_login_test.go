package identitytest_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferencePhoneOTPLoginLoopback drives a genuinely verified disposable
// phone through the published helper. Only the exact committed Send's capture
// control is returned to the parent; the code crosses the private stdin pipe.
func TestReferencePhoneOTPLoginLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PHONE_OTP_LOGIN_STDIN") != "1" {
		t.Skip("no isolated Reference phone OTP login fixture supplied")
	}
	reader := bufio.NewReaderSize(os.Stdin, 16386)
	readFrame := func(maximum int) []byte {
		t.Helper()
		wire, err := reader.ReadSlice('\n')
		if err != nil || len(wire) < 2 || len(wire) > maximum+1 {
			clear(wire)
			t.Fatal("invalid bounded phone OTP fixture frame")
		}
		return wire[:len(wire)-1]
	}
	first := readFrame(16384)
	var input struct {
		Origin, Certificate, PhoneNumber, CookieName string
		TenantID, UserID, SendKey                    string
		Remember                                     bool
		SameSite                                     int
	}
	decoder := json.NewDecoder(bytes.NewReader(first))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.PhoneNumber != "+12025550123" ||
		input.SendKey != "reference-phone-otp-toolkit" || input.CookieName != "__Host-session" || input.TenantID == "" || input.UserID == "" || input.SameSite != int(http.SameSiteStrictMode) {
		clear(first)
		t.Fatal("invalid private Reference phone OTP fixture")
	}
	clear(first)
	defer func() { input.PhoneNumber, input.SendKey = "", "" }()
	origin, err := canonicalReferenceDriverOrigin(input.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(input.Certificate)) {
		t.Fatal("invalid Reference phone OTP loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated Reference phone OTP browser")
	}
	browser := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	captures := 0
	response, err := identitytest.IdentitytestPhoneOTPLogin(t, ctx, identitytest.PhoneOTPLoginRequest{
		Client: browser, Origin: origin.String(), Number: input.PhoneNumber, Remember: input.Remember, SendKey: input.SendKey,
		Capture: func(ctx context.Context, command identity.CommandID) ([]byte, error) {
			captures++
			if captures != 1 || ctx.Err() != nil {
				t.Fatal("phone OTP capture lost single bounded original Send custody")
			}
			if _, err := identity.ParseCommandID(string(command)); err != nil {
				t.Fatal("phone OTP capture did not receive a canonical committed command")
			}
			if _, err := fmt.Fprintf(os.Stdout, "IDENTITYTEST_PHONE_OTP_CAPTURE %s\n", command); err != nil {
				t.Fatal("phone OTP capture control delivery failed")
			}
			second := readFrame(128)
			defer clear(second)
			var supplied struct{ Code string }
			decoder := json.NewDecoder(bytes.NewReader(second))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&supplied) != nil || decoder.Decode(new(any)) != io.EOF || len(supplied.Code) != 6 || strings.Trim(supplied.Code, "0123456789") != "" {
				t.Fatal("invalid private Reference phone OTP capture")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("phone OTP fixture requires exactly two input frames and closed stdin")
			}
			code := []byte(supplied.Code)
			supplied.Code = ""
			return code, nil
		},
	})
	if err != nil || response == nil {
		t.Fatal("real Reference phone OTP dialog did not return a response")
	}
	defer response.Body.Close()
	request := response.Request
	if captures != 1 || response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
		request == nil || request.URL == nil || request.Method != http.MethodPost || request.URL.String() != origin.String()+"/v1/phone/signin" ||
		request.Header.Get("Origin") != origin.String() || request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Authorization") != "" || request.Header.Get("Idempotency-Key") != "" ||
		len(response.Header.Values("Set-Cookie")) != 1 || len(response.Header.Values("X-CSRF-Token")) != 1 {
		t.Fatal("real Reference phone OTP signin lost original request, TLS or response custody")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(response, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" ||
		signed.SessionID == "" || signed.CommandID == "" || signed.ChallengeRequired || signed.Error != "" {
		t.Fatal("real Reference phone OTP signin did not commit its original native session")
	}
	if _, err := identity.ParseCommandID(string(signed.CommandID)); err != nil {
		t.Fatal("real Reference phone OTP signin lost its native command")
	}
	if _, err := session.ParseCSRFToken(response.Header.Get("X-CSRF-Token")); err != nil {
		t.Fatal("real Reference phone OTP signin lost its native synchronizer")
	}
	cookies := response.Cookies()
	if len(cookies) != 1 {
		t.Fatal("real Reference phone OTP signin did not issue exactly one ordinary session")
	}
	cookie := cookies[0]
	if cookie.Name != input.CookieName || cookie.Value == "" || cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.Partitioned || cookie.SameSite != http.SameSite(input.SameSite) {
		t.Fatal("real Reference phone OTP signin changed its native session cookie policy")
	}
	if input.Remember {
		if cookie.MaxAge <= 0 || !cookie.Expires.After(time.Now()) {
			t.Fatal("real Reference phone OTP persistent choice did not persist its original cookie")
		}
	} else if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
		t.Fatal("real Reference phone OTP browser choice unexpectedly persisted its cookie")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: input.CookieName, SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal("invalid original Reference phone OTP session policy")
	}
	if _, err := identitytest.NewSessionFixture(t, response, policy); err != nil {
		t.Fatal("cannot adopt original committed Reference phone OTP session")
	}
	read, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct native phone OTP current-session read")
	}
	currentResponse, err := browser.Do(read)
	if err != nil || currentResponse == nil {
		t.Fatal("real Reference phone OTP current-session read failed")
	}
	var current referenceSessionProjection
	if readReferenceConsumerJSON(currentResponse, &current) != nil || currentResponse.StatusCode != http.StatusOK || currentResponse.TLS == nil || len(currentResponse.TLS.VerifiedChains) == 0 ||
		currentResponse.Request == nil || currentResponse.Request.URL == nil || currentResponse.Request.Method != http.MethodGet || currentResponse.Request.URL.String() != origin.String()+"/v1/session/get" ||
		!current.Authenticated || current.Principal == nil || string(current.Principal.TenantID) != input.TenantID || string(current.Principal.UserID) != input.UserID || current.Session == nil || current.Session.ID != signed.SessionID {
		t.Fatal("real Reference did not authenticate the original phone OTP session cookie")
	}
	t.Log("identitytest phone OTP login verified")
}
