package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestTOTPEnrollmentPreservesNativeProtocol(t *testing.T) {
	for _, confirmation := range []bool{false, true} {
		for _, status := range []int{200, 403, 409, 503, 307} {
			t.Run(fmt.Sprint(confirmation, "/", status), func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Error("enrollment request has invalid JSON")
					}
					want := map[string]string{"commandID": "AQEBAQEBAQEBAQEBAQEBAQ", "enrollmentID": "AgICAgICAgICAgICAgICAg"}
					path, variant := "/v1/mfa/totp-uri", ""
					if confirmation {
						path, variant = "/v1/mfa/totp-verify", "enrollment"
						want = map[string]string{"commandID": "AQEBAQEBAQEBAQEBAQEBAQ", "factorID": "AgICAgICAgICAgICAgICAg", "code": "000123"}
					}
					if !reflect.DeepEqual(body, want) || r.Method != http.MethodPost || r.URL.RequestURI() != path || r.Header.Get("X-MFA-Variant") != variant || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != cookieRefreshTestProof {
						t.Error("helper changed original enrollment intent or native variant")
					}
					cookies := r.Cookies()
					if len(cookies) != 1 || cookies[0].Value != cookieRefreshTestOriginal || r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" {
						t.Error("helper substituted cookie or added authority")
					}
					w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
					w.Header().Set("Set-Cookie", "synthetic-successor=not-adopted; Secure")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, `{"native":"unparsed"}`)
				}))
				t.Cleanup(server.Close)
				base := cookieRefreshServerRequest(t, server)
				jar, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: base.Session})
				if err != nil {
					t.Fatal("original cookie fixture unavailable")
				}
				spy := &cookieRefreshTestJar{jar: jar.Jar}
				base.Client.Jar = spy
				uri := MFATOTPURIRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", EnrollmentID: "AgICAgICAgICAgICAgICAg"}
				var response *http.Response
				if confirmation {
					response, err = IdentitytestMFATOTPConfirm(t, t.Context(), MFATOTPConfirmRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF, CommandID: uri.CommandID, FactorID: uri.EnrollmentID, Code: "000123"})
				} else {
					response, err = IdentitytestMFATOTPURI(t, t.Context(), uri)
				}
				if err != nil || response == nil || response.StatusCode != status || response.Request.GetBody != nil || len(response.Cookies()) != 1 {
					t.Fatal("helper transformed native response or enabled body replay")
				}
				wire, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(wire) != `{"native":"unparsed"}` || calls.Load() != 1 || spy.reads.Load() != 0 || spy.writes.Load() != 0 {
					t.Fatal("helper consumed native body, retried, followed redirect or used caller jar")
				}
			})
		}
	}
}

func TestIdentitytestTOTPEnrollmentRejectsInvalidCustodyBeforeIO(t *testing.T) {
	base := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
	valid := MFATOTPURIRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", EnrollmentID: "AgICAgICAgICAgICAgICAg"}
	for _, change := range []func(*MFATOTPURIRequest){
		func(r *MFATOTPURIRequest) { r.CommandID = "" },
		func(r *MFATOTPURIRequest) { r.EnrollmentID = "" },
		func(r *MFATOTPURIRequest) { r.EnrollmentID = r.CommandID },
		func(r *MFATOTPURIRequest) { r.CSRF = "private-invalid" },
		func(r *MFATOTPURIRequest) { r.Origin += "/" },
		func(r *MFATOTPURIRequest) { r.Client = nil },
		func(r *MFATOTPURIRequest) { r.Session = SessionFixture{} },
	} {
		req := valid
		change(&req)
		response, err := IdentitytestMFATOTPURI(t, t.Context(), req)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("invalid enrollment URI custody reached IO")
		}
	}
	for _, code := range []string{"", "12345", "1234567", "１２３４５６", "12345\n"} {
		response, err := IdentitytestMFATOTPConfirm(t, t.Context(), MFATOTPConfirmRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF, CommandID: valid.CommandID, FactorID: valid.EnrollmentID, Code: code})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("invalid authenticator observation reached IO")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestMFATOTPURI(t, ctx, valid); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled URI disclosure reached IO")
	}
	for _, value := range []any{valid, MFATOTPConfirmRequest{Code: "private-observation", CSRF: "private-synchronizer"}} {
		if strings.Contains(fmt.Sprintf("%+v %#v", value, value), "private-") {
			t.Fatal("enrollment request formatting disclosed custody")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("enrollment request permitted implicit custody export")
		}
	}
}
