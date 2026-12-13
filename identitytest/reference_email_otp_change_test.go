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
)

// TestReferenceEmailOTPChangeLoopback consumes only the real fixture's original
// already-committed fresh-password change, browser and delivered OTP. The parent
// retains delivery processing and database/session assertions.
func TestReferenceEmailOTPChangeLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_EMAIL_OTP_CHANGE_STDIN") != "1" {
		t.Skip("no isolated Reference primary-email OTP change fixture supplied")
	}
	reader := bufio.NewReaderSize(os.Stdin, 16386)
	readFrame := func(maximum int) []byte {
		t.Helper()
		frame, err := reader.ReadSlice('\n')
		if err != nil || len(frame) < 2 || len(frame) > maximum+1 {
			clear(frame)
			t.Fatal("invalid bounded private email change fixture frame")
		}
		return frame[:len(frame)-1]
	}
	first := readFrame(16384)
	var input struct {
		Origin, Certificate, SessionCookie, DeviceCookie  string
		CSRF, FlowID, OriginCommandID, AddressID, SendKey string
	}
	decoder := json.NewDecoder(bytes.NewReader(first))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		clear(first)
		t.Fatal("invalid private Reference email change fixture")
	}
	clear(first)
	defer func() {
		input.SessionCookie, input.DeviceCookie, input.CSRF = "", "", ""
		input.FlowID, input.OriginCommandID, input.AddressID, input.SendKey = "", "", "", ""
	}()
	origin, err := canonicalReferenceDriverOrigin(input.Origin)
	trust := x509.NewCertPool()
	if err != nil || !trust.AppendCertsFromPEM([]byte(input.Certificate)) {
		t.Fatal("invalid Reference email change loopback trust")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13},
		MaxConnsPerHost: 2, MaxIdleConns: 2,
		TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated Reference email change browser")
	}
	for _, selected := range []struct{ header, name string }{{input.SessionCookie, "__Host-session"}, {input.DeviceCookie, "__Host-identity_device"}} {
		cookie, err := http.ParseSetCookie(selected.header)
		if err != nil || cookie.Name != selected.name || cookie.Value == "" || cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.Partitioned {
			t.Fatal("invalid original Reference email change cookie custody")
		}
		jar.SetCookies(origin, []*http.Cookie{cookie})
	}
	browser := &http.Client{Transport: transport, Jar: jar, Timeout: 8 * time.Second}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	captures := 0
	response, err := identitytest.IdentitytestEmailOTPChange(t, ctx, identitytest.EmailOTPChangeRequest{
		Client: browser, Origin: origin.String(), CSRF: input.CSRF, FlowID: input.FlowID,
		OriginCommandID: identity.CommandID(input.OriginCommandID), AddressID: identity.IdentifierID(input.AddressID), SendKey: input.SendKey,
		Capture: func(ctx context.Context, command identity.CommandID) ([]byte, error) {
			captures++
			if captures != 1 || ctx.Err() != nil {
				t.Fatal("email change capture lost single bounded original Send custody")
			}
			if _, err := identity.ParseCommandID(string(command)); err != nil {
				t.Fatal("email change capture did not receive a canonical committed Send")
			}
			if _, err := fmt.Fprintf(os.Stdout, "IDENTITYTEST_EMAIL_OTP_CHANGE_CAPTURE %s\n", command); err != nil {
				t.Fatal("email change capture control delivery failed")
			}
			second := readFrame(128)
			defer clear(second)
			var supplied struct{ Code string }
			decoder := json.NewDecoder(bytes.NewReader(second))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&supplied) != nil || decoder.Decode(new(any)) != io.EOF || len(supplied.Code) != 6 || strings.Trim(supplied.Code, "0123456789") != "" {
				t.Fatal("invalid private Reference email change delivery")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("email change fixture requires two frames and closed stdin")
			}
			code := []byte(supplied.Code)
			supplied.Code = ""
			return code, nil
		},
	})
	if err != nil || response == nil {
		t.Fatal("real Reference primary-email OTP change did not return a response")
	}
	defer response.Body.Close()
	request := response.Request
	if captures != 1 || response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || request == nil || request.URL == nil || request.Method != http.MethodPost || request.URL.String() != origin.String()+"/v1/otp/email-change-confirm" || request.Header.Get("Origin") != origin.String() || request.Header.Get("X-CSRF-Token") != input.CSRF || request.Header.Get("Idempotency-Key") != "" || request.Header.Get("Authorization") != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("real Reference email change lost original request, TLS or response custody")
	}
	var changed struct {
		Accepted, Changed                          bool
		CommandID, CommitOutcome, AddressID, Error string
		AddressVersion                             uint64
		Recovery                                   json.RawMessage
	}
	if readReferenceConsumerJSON(response, &changed) != nil || changed.Accepted || !changed.Changed || changed.CommitOutcome != "committed" || changed.AddressID != input.AddressID || changed.AddressVersion != 2 || changed.Error != "" || len(changed.Recovery) == 0 || bytes.Equal(changed.Recovery, []byte("null")) {
		t.Fatal("real Reference email change did not commit the original candidate")
	}
	if _, err := identity.ParseCommandID(changed.CommandID); err != nil {
		t.Fatal("real Reference email change lost its native completion command")
	}
	clear(changed.Recovery)
	t.Log("identitytest primary-email OTP change verified")
}
