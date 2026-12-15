package phonehttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
)

type signupFeatureFixture struct {
	config        SignupVerificationConfig
	sendRequest   *http.Request
	verifyRequest *http.Request
	sendEvents    *[]string
	verifyEvents  *[]string
}

func newSignupFeatureFixture(t *testing.T) signupFeatureFixture {
	t.Helper()
	send, sendRequest, nativeSend, _, sendEvents := signupSendHandlerFixture(t)
	verify, verifyRequest, _, _, verifyEvents := signupVerifyHandlerFixture(t)
	nativeSend.send = func(_ context.Context, request otp.SendRequest) (otp.SendResult, error) {
		*sendEvents = append(*sendEvents, "send")
		if request.Validate() != nil || request.UserID != "" || request.Caller.PolicyRevision != verify.PolicyRevision || request.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount {
			t.Error("selected signup Send lost anonymous scope or configured caller")
		}
		return otp.SendResult{CommandID: "AgICAgICAgICAgICAgICAg", Outcome: identity.CommitOutcomeCommitted}, nil
	}
	return signupFeatureFixture{
		config: SignupVerificationConfig{
			Network: verify.Network, Origin: verify.Origin, FlowCookie: verify.FlowCookie,
			SessionCookie: verify.SessionCookie, Device: verify.Device,
			SignupSend: nativeSend, SignupVerify: verify.Service, NumberPolicy: send.NumberPolicy,
			DeliveryRate: send.DeliveryRate, VerificationRate: verify.VerificationRate,
			ActorID: verify.ActorID, PolicyRevision: verify.PolicyRevision, Audience: verify.Audience,
			Now: verify.Now, MaximumDuration: verify.MaximumDuration,
		},
		sendRequest: sendRequest, verifyRequest: verifyRequest,
		sendEvents: sendEvents, verifyEvents: verifyEvents,
	}
}

func documentedSignupFeature(t *testing.T, c SignupVerificationConfig, enrollment *VerificationConfig) (http.Handler, []byte) {
	t.Helper()
	feature, err := NewSignupVerificationFeature(c, enrollment)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h, doc.JSON()
}

func TestSignupVerificationFeatureServesSelectedSignupThroughCanonicalOperations(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		operation  string
		enrollment bool
	}{
		{"signup-send", "send", false},
		{"signup-verify", "verify", false},
		{"combined-send", "send", true},
		{"combined-verify", "verify", true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newSignupFeatureFixture(t)
			var enrollment *VerificationConfig
			if scenario.enrollment {
				c, _, _ := signupFeatureEnrollmentFixture(t, f)
				enrollment = &c
			}
			h, document := documentedSignupFeature(t, f.config, enrollment)
			var doc struct {
				Paths map[string]map[string]struct {
					OperationID string `json:"operationId"`
				} `json:"paths"`
			}
			if err := json.Unmarshal(document, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Paths) != 3 || doc.Paths["/v1/phone/send-verification"]["post"].OperationID != "identity.phone.send-verification" || doc.Paths["/v1/phone/verify"]["post"].OperationID != "identity.phone.verify" || doc.Paths["/v1/phone/verify/recover"]["post"].OperationID != "identity.phone.verify.recover" {
				t.Fatal("selected signup document lost or duplicated canonical operations")
			}
			if len(*f.sendEvents) != 0 || len(*f.verifyEvents) != 0 {
				t.Fatal("feature construction invoked native owners or admission")
			}
			r := f.verifyRequest
			if scenario.operation == "send" {
				r = f.sendRequest
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if scenario.operation == "send" {
				assertSignupSendResponse(t, w, http.StatusAccepted, true, "committed", "AgICAgICAgICAgICAgICAg", "")
				if len(*f.sendEvents) != 3 || len(*f.verifyEvents) != 0 {
					t.Fatal("canonical Send did not exclusively use the selected signup owner")
				}
				return
			}
			var response signupVerifyResponse
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != http.StatusOK || !response.Verified || response.SessionID != "new-session" || response.CommitOutcome != "committed" {
				t.Fatalf("canonical Verify did not publish fresh signup: status=%d body=%s", w.Code, w.Body.String())
			}
			cookies := w.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != "__Host-identity_session" || !cookies[0].Secure || !cookies[0].HttpOnly || w.Header().Get("X-CSRF-Token") == "" || len(*f.verifyEvents) != 4 || len(*f.sendEvents) != 0 {
				t.Fatal("canonical Verify lost isolated native admission or secure credential publication")
			}
			if strings.Contains(w.Body.String(), cookies[0].Value) || strings.Contains(w.Body.String(), w.Header().Get("X-CSRF-Token")) {
				t.Fatal("signup credentials escaped their selected response headers")
			}
		})
	}
}

func TestSignupVerificationFeatureNeverFallsBackFromEnrollmentMarkers(t *testing.T) {
	for _, operation := range []string{"send", "verify"} {
		for _, marker := range []string{"session", "custom-session", "csrf", "empty-csrf", "malformed-session"} {
			t.Run(operation+"/"+marker, func(t *testing.T) {
				f := newSignupFeatureFixture(t)
				if marker == "custom-session" {
					cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-custom_session", SameSite: http.SameSiteLaxMode})
					if err != nil {
						t.Fatal(err)
					}
					f.config.SessionCookie = cookie
				}
				h, _ := documentedSignupFeature(t, f.config, nil)
				r := f.verifyRequest
				if operation == "send" {
					r = f.sendRequest
				}
				switch marker {
				case "session":
					r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
				case "custom-session":
					r.AddCookie(&http.Cookie{Name: "__Host-custom_session", Value: strings.Repeat("A", 43)})
				case "csrf":
					r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
				case "empty-csrf":
					r.Header["X-CSRF-Token"] = []string{""}
				case "malformed-session":
					r.Header.Set("Cookie", r.Header.Get("Cookie")+`; __Host-identity_session="unfinished`)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code < 400 || len(*f.sendEvents) != 0 || len(*f.verifyEvents) != 0 || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
					t.Fatalf("enrollment marker fell back to signup without an enrollment owner: status=%d", w.Code)
				}
				if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
					t.Fatal("early rejection did not retain safe JSON response headers")
				}
			})
		}
	}
}

type signupFeatureEnrollment struct {
	record      session.Session
	sourceError error
	reads       int
	verifies    int
}

func (*signupFeatureEnrollment) SendVerification(context.Context, phone.EnrollmentRequest) (phone.EnrollmentResult, error) {
	return phone.EnrollmentResult{}, identity.ForbiddenError{}
}

func (o *signupFeatureEnrollment) Verify(context.Context, phone.VerificationRequest) (phone.VerificationResult, error) {
	o.verifies++
	return phone.VerificationResult{}, identity.ForbiddenError{}
}

func (*signupFeatureEnrollment) RecoverVerification(context.Context, phone.VerificationRecoveryRequest) (phone.VerificationResult, error) {
	return phone.VerificationResult{}, identity.ForbiddenError{}
}

func (o *signupFeatureEnrollment) PhoneVerificationSession(context.Context, identity.TenantID, otp.SendFlow) (session.Session, error) {
	o.reads++
	return o.record, o.sourceError
}

func (*signupFeatureEnrollment) PhoneEnrollmentDestination(context.Context, phone.EnrollmentRequest) (phone.Number, error) {
	return phone.Number{}, identity.ForbiddenError{}
}

func (*signupFeatureEnrollment) PhoneVerificationLifetime(context.Context, phone.VerificationRequest) (time.Duration, error) {
	return time.Minute, nil
}

func (*signupFeatureEnrollment) Reauthentication(context.Context, auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	return auth.SignedReauthenticationRecord{}, identity.ForbiddenError{}
}

func signupFeatureEnrollmentFixture(t *testing.T, f signupFeatureFixture) (VerificationConfig, *signupFeatureEnrollment, *http.Request) {
	t.Helper()
	_, issued := signupVerifyResult(t)
	spec, err := issued.Issuance.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication = session.AuthenticationMetadata{
		Kind: session.AuthenticationVerified, ProofVersion: 1, CredentialID: "original-password", CredentialVersion: 1,
		Proof: auth.Proof{ID: "AwMDAwMDAwMDAwMDAwMDAw", Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: spec.Audience, IssuedAt: spec.IssuedAt, ExpiresAt: spec.IssuedAt.Add(time.Minute)},
	}
	record, err := session.NewSessionWithCSRF(spec, issued.Issuance.Session.CSRFState())
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := issued.CSRFToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	token, err := issued.Issuance.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	r := f.verifyRequest.Clone(t.Context())
	wire := `{"flowID":"new-session","sendCommandID":"AgICAgICAgICAgICAgICAg","code":"123456"}`
	r.Body, r.ContentLength = body(wire), int64(len(wire))
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: token})
	r.Header.Set("X-CSRF-Token", csrf)
	owner := &signupFeatureEnrollment{record: record}
	c := VerificationConfig{Network: f.config.Network, Origin: f.config.Origin, Cookie: f.config.SessionCookie, Device: f.config.Device, CSRFKeys: []session.CSRFKey{key}, Service: owner, Source: owner, Proofs: owner, NumberPolicy: f.config.NumberPolicy, DeliveryRate: f.config.DeliveryRate, VerificationRate: f.config.VerificationRate, PolicyRevision: f.config.PolicyRevision, Now: f.config.Now, MaximumDuration: f.config.MaximumDuration}
	return c, owner, r
}

func TestSignupVerificationFeatureKeepsEnrollmentWithAmbientFlowCookie(t *testing.T) {
	for _, scenario := range []string{"native-denial", "source-unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			f := newSignupFeatureFixture(t)
			enrollment, owner, r := signupFeatureEnrollmentFixture(t, f)
			wantStatus, wantVerifies := http.StatusForbidden, 1
			if scenario == "source-unavailable" {
				owner.sourceError = identityhttp.ErrUnavailable
				wantStatus, wantVerifies = http.StatusServiceUnavailable, 0
			}
			h, document := documentedSignupFeature(t, f.config, &enrollment)
			var doc struct {
				Paths map[string]json.RawMessage `json:"paths"`
			}
			if err := json.Unmarshal(document, &doc); err != nil || len(doc.Paths) != 3 || doc.Paths["/v1/phone/verify/recover"] == nil {
				t.Fatal("explicit enrollment did not retain its canonical recovery operation")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != wantStatus || owner.reads != 1 || owner.verifies != wantVerifies || len(*f.sendEvents) != 0 || strings.Contains(strings.Join(*f.verifyEvents, ","), "source") || strings.Contains(strings.Join(*f.verifyEvents, ","), "verify") {
				t.Fatalf("ambient signup flow displaced enrollment or an enrollment failure fell back: status=%d reads=%d verifies=%d", w.Code, owner.reads, owner.verifies)
			}
			if len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("enrollment denial issued signup credentials")
			}
		})
	}
}

func TestSignupVerificationFeatureRequiresCompleteExplicitSelection(t *testing.T) {
	for _, missing := range []string{"send", "verify", "number", "delivery-rate", "verification-rate", "flow-cookie", "session-cookie", "device", "actor", "revision", "audience", "clock"} {
		t.Run(missing, func(t *testing.T) {
			f := newSignupFeatureFixture(t)
			c := f.config
			switch missing {
			case "send":
				c.SignupSend = nil
			case "verify":
				c.SignupVerify = nil
			case "number":
				c.NumberPolicy = nil
			case "delivery-rate":
				c.DeliveryRate = nil
			case "verification-rate":
				c.VerificationRate = nil
			case "flow-cookie":
				c.FlowCookie = session.CookiePolicy{}
			case "session-cookie":
				c.SessionCookie = session.CookiePolicy{}
			case "device":
				c.Device = session.BrowserDeviceConfig{}
			case "actor":
				c.ActorID = ""
			case "revision":
				c.PolicyRevision = 0
			case "audience":
				c.Audience = ""
			case "clock":
				c.Now = nil
			}
			feature, err := NewSignupVerificationFeature(c, nil)
			if err == nil || len(feature.Operations()) != 0 || len(*f.sendEvents) != 0 || len(*f.verifyEvents) != 0 {
				t.Fatal("incomplete signup configuration exposed a partial feature or invoked an owner")
			}
		})
	}
	f := newSignupFeatureFixture(t)
	feature, err := NewSignupVerificationFeature(f.config, &VerificationConfig{})
	if err == nil || len(feature.Operations()) != 0 {
		t.Fatal("invalid explicitly selected enrollment silently downgraded to signup")
	}
}
