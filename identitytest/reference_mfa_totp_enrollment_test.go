package identitytest_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// The native parent supplies only an original successful ordinary-session header
// and genuine pending enrollment through private stdin. Reconstructing metadata
// for adoption grants no authority; the live native owners authenticate it.
func TestReferenceTOTPEnrollmentLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_TOTP_ENROLLMENT_STDIN") != "1" {
		t.Skip("no isolated Reference TOTP enrollment fixture supplied")
	}
	var fixture struct {
		Origin, Certificate, SigninSetCookie, CookieName   string
		SameSite                                           int
		CSRF, EnrollmentID, URICommandID, ConfirmCommandID string
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	origin, err := canonicalReferenceDriverOrigin(fixture.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(fixture.Certificate)) {
		t.Fatal("invalid original TOTP consumer loopback trust")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: fixture.CookieName, SameSite: http.SameSite(fixture.SameSite)})
	if err != nil {
		t.Fatal("invalid original TOTP ordinary-session policy")
	}
	attributes, err := policy.DeletionAttributes()
	cookie, parseErr := http.ParseSetCookie(fixture.SigninSetCookie)
	if err != nil || parseErr != nil || !referenceRefreshCookieScope(cookie, attributes) {
		t.Fatal("invalid original TOTP ordinary-session header")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	adopted, err := identitytest.NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK,
		Header: http.Header{"Set-Cookie": {fixture.SigninSetCookie}}, Request: &http.Request{URL: origin},
		TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("cannot adopt original native TOTP ordinary session")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	read := func(response *http.Response, err error, status int, dest any) {
		t.Helper()
		if response == nil || err != nil {
			t.Fatal("native TOTP consumer request did not complete")
		}
		defer response.Body.Close()
		if response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatalf("native TOTP consumer lost selected result or delivery policy (HTTP %d)", response.StatusCode)
		}
		if readReferenceConsumerJSON(response, dest) != nil {
			t.Fatal("native TOTP consumer response was not bounded JSON")
		}
	}
	type projection struct {
		Disclosed, Activated                                         bool
		URI, CommitOutcome, CommandID, EnrollmentID, FactorID, Error string
		Version                                                      uint64
	}
	wrongCSRF := "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
	if wrongCSRF == fixture.CSRF {
		t.Fatal("negative TOTP synchronizer unexpectedly matched original")
	}
	uriRequest := identitytest.MFATOTPURIRequest{Client: client, Origin: origin.String(), Session: adopted,
		CSRF: wrongCSRF, CommandID: fixture.URICommandID, EnrollmentID: fixture.EnrollmentID}
	var denied projection
	response, err := identitytest.IdentitytestMFATOTPURI(t, ctx, uriRequest)
	read(response, err, http.StatusForbidden, &denied)
	if denied.Disclosed || denied.URI != "" || denied.CommitOutcome != "none" {
		t.Fatal("denied native TOTP URI request disclosed or consumed factor material")
	}
	uriRequest.CSRF = fixture.CSRF
	var disclosed projection
	response, err = identitytest.IdentitytestMFATOTPURI(t, ctx, uriRequest)
	read(response, err, http.StatusOK, &disclosed)
	if !disclosed.Disclosed || disclosed.URI == "" || disclosed.EnrollmentID != fixture.EnrollmentID || disclosed.CommandID != fixture.URICommandID || disclosed.CommitOutcome != "committed" {
		t.Fatal("native TOTP URI did not disclose the original pending enrollment")
	}
	var replay projection
	response, err = identitytest.IdentitytestMFATOTPURI(t, ctx, uriRequest)
	read(response, err, http.StatusConflict, &replay)
	if replay.Disclosed || replay.URI != "" || replay.CommitOutcome != "committed" || replay.CommandID != fixture.URICommandID {
		t.Fatal("explicit original URI retry redelivered factor material")
	}
	parsed, err := url.Parse(disclosed.URI)
	if err != nil || parsed.Scheme != "otpauth" || parsed.Host != "totp" || parsed.Query().Get("algorithm") != "SHA1" || parsed.Query().Get("digits") != "6" || parsed.Query().Get("period") != "30" || parsed.Query().Get("issuer") != "Example" {
		t.Fatal("native TOTP URI did not retain the selected authenticator profile")
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(parsed.Query().Get("secret"))
	if err != nil || len(secret) != 32 {
		t.Fatal("native TOTP URI did not carry bounded authenticator material")
	}
	defer clear(secret)
	// This separate disposable authenticator consumes the real URI. The public
	// helper accepts the observation without generating or validating a code.
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(time.Now().Unix()/30))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(counter[:])
	digest := mac.Sum(nil)
	defer clear(digest)
	offset := digest[len(digest)-1] & 15
	code := fmt.Sprintf("%06d", (binary.BigEndian.Uint32(digest[offset:offset+4])&0x7fffffff)%1000000)
	confirmation := identitytest.MFATOTPConfirmRequest{Client: client, Origin: origin.String(), Session: adopted,
		CSRF: wrongCSRF, CommandID: fixture.ConfirmCommandID, FactorID: fixture.EnrollmentID, Code: code}
	denied = projection{}
	response, err = identitytest.IdentitytestMFATOTPConfirm(t, ctx, confirmation)
	read(response, err, http.StatusForbidden, &denied)
	if denied.Activated || denied.CommitOutcome != "none" {
		t.Fatal("denied native TOTP confirmation activated the pending factor")
	}
	confirmation.CSRF = fixture.CSRF
	var activated projection
	response, err = identitytest.IdentitytestMFATOTPConfirm(t, ctx, confirmation)
	read(response, err, http.StatusOK, &activated)
	if !activated.Activated || activated.CommitOutcome != "committed" || activated.CommandID != fixture.ConfirmCommandID || activated.FactorID != fixture.EnrollmentID || activated.Version == 0 {
		t.Fatal("native TOTP confirmation did not activate the original pending factor")
	}
	replay = projection{}
	response, err = identitytest.IdentitytestMFATOTPConfirm(t, ctx, confirmation)
	read(response, err, http.StatusOK, &replay)
	if !replay.Activated || replay.CommandID != activated.CommandID || replay.FactorID != activated.FactorID || replay.Version != activated.Version || replay.CommitOutcome != "committed" {
		t.Fatal("explicit original confirmation retry changed its committed outcome")
	}
	t.Log("identitytest TOTP enrollment verified")
}
