package otphttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

// Transport tests borrow a native contract boundary; actual code/password,
// hidden-capability and atomic session effects are proven by the native and
// subsequent Reference integration tests, not by this owner.
type resetOwner struct {
	*sendOwner
	completed, recovered, sources int
	sourceErr, err                error
	last                          otp.PasswordResetRequest
	result                        otp.PasswordResetResult
}

func (s *resetOwner) PasswordResetCompletionRateSource(ctx context.Context, tenant identity.TenantID, flow otp.SendFlow, source identity.CommandID, caller authorization.DecisionContext) (identity.UserID, string, time.Duration, error) {
	s.sources++
	if caller.Request.Resource.Type != "identity.user" || caller.Request.Resource.ID != "" || caller.Request.Action != "identity.otp.password-reset" {
		s.t.Error("replacement or incorrect source authorization")
	}
	return "original-user", string(source), time.Minute, s.sourceErr
}
func (s *resetOwner) PasswordReset(ctx context.Context, r otp.PasswordResetRequest) (otp.PasswordResetResult, error) {
	s.completed++
	s.last = r
	if r.Validate() != nil || r.NewPassword.Len() != len(" synthetic replacement ") {
		s.t.Error("native reset input changed")
	}
	if err := r.NewPassword.Use(func(value []byte) error {
		if !bytes.Equal(value, []byte(" synthetic replacement ")) {
			return errors.New("replacement bytes changed")
		}
		return nil
	}); err != nil {
		s.t.Error("replacement password was normalized or unavailable")
	}
	if _, ok := ctx.Deadline(); !ok {
		s.t.Error("unbounded reset")
	}
	return s.result, s.err
}
func (s *resetOwner) RecoverPasswordReset(ctx context.Context, r otp.PasswordResetRecoveryRequest) (otp.PasswordResetResult, error) {
	s.recovered++
	if r.Caller.Request.Action != "identity.otp.password-reset" || r.Caller.Request.Resource.Type != "identity.user" || r.Caller.Request.Resource.ID != "" {
		s.t.Error("recovery replaced original native authorization scope")
	}
	return s.result, s.err
}

func resetFixture(t *testing.T) (otphttp.PasswordResetConfig, *resetOwner, *http.Request) {
	t.Helper()
	c, send, r := sendFixture(t)
	c.Network.Limits.MaximumFields = 64
	_, ordinary, _ := fixture(t)
	rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: &emailVerificationFuzzRate{&shared{ordinary.backend}}, Namespace: "reset-http", Key: [32]byte{3}, Now: c.Now, MaximumDuration: c.MaximumDuration})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	command, _ := identity.NewCommandID()
	recovery, err := otp.NewPasswordResetRecovery(otp.CheckRecoveryBindings{SendCommandID: send.result.CommandID, Attempt: otp.AttemptRecoveryIdentity{CommandID: command, TenantID: "tenant-a", AttemptID: "AQEBAQEBAQEBAQEBAQEBAQ", Fingerprint: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI", FingerprintKeyVersion: 1}, ExpectedVersion: 1, DigestKeyVersion: 1, ScopeDigest: [32]byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	owner := &resetOwner{sendOwner: send, result: otp.PasswordResetResult{CommandID: command, Outcome: identity.CommitOutcomeCommitted, CredentialID: "password", CredentialVersion: 2, CredentialAuthorityVersion: 2, SessionsRevoked: true, Recovery: recovery}}
	return otphttp.PasswordResetConfig{Network: c.Network, Service: owner, Source: owner, DeliveryRate: c.Rate, CompletionRate: rate, Origin: c.Origin, Cookie: c.FlowCookie, Device: c.Device, Address: c.Address, ActorID: c.ActorID, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration}, owner, r
}

func resetRequest(c otphttp.PasswordResetConfig, s *resetOwner, r *http.Request, recover bool) *http.Request {
	var body []byte
	if recover {
		b, _ := s.result.Recovery.Bindings()
		wire := otphttp.SigninRecovery{SendCommandID: b.SendCommandID, Attempt: otphttp.SigninAttempt{CommandID: b.Attempt.CommandID, TenantID: b.Attempt.TenantID, AttemptID: string(b.Attempt.AttemptID), Fingerprint: string(b.Attempt.Fingerprint), FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion}, ExpectedVersion: b.ExpectedVersion, DigestKeyVersion: b.DigestKeyVersion, ScopeDigest: b.ScopeDigest}
		body, _ = json.Marshal(map[string]any{"flowID": "AQEBAQEBAQEBAQEBAQEBAQ", "recovery": wire})
	} else {
		body, _ = json.Marshal(map[string]any{"flowID": "AQEBAQEBAQEBAQEBAQEBAQ", "sendCommandID": s.sendOwner.result.CommandID, "code": "123456", "newPassword": " synthetic replacement "})
	}
	next := request(string(body))
	next.URL.Path = "/v1/otp/password-reset"
	if recover {
		next.URL.Path += "/recover"
	}
	next.RequestURI = next.URL.RequestURI()
	for _, cookie := range r.Cookies() {
		if cookie.Name == "__Host-identity_device" {
			next.AddCookie(cookie)
		}
	}
	return next
}

func TestPasswordResetSendSelectsOnlyNativeReset(t *testing.T) {
	c, s, r := resetFixture(t)
	h, err := otphttp.NewPasswordResetSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusAccepted || s.calls != 1 || s.sendOwner.last.Purpose != otp.PurposePasswordReset || s.sendOwner.last.TargetID != "identity.otp.password-reset" || s.sendOwner.last.Caller.Request.Action != "identity.otp.send" {
		t.Fatal("selected native Send missing", w.Code)
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("reset issued credentials")
	}
}

func TestPasswordResetSendRejectsSessionAndCallerPurposeOverrides(t *testing.T) {
	for _, variant := range []string{"authorization", "synchronizer", "purpose"} {
		t.Run(variant, func(t *testing.T) {
			c, s, r := resetFixture(t)
			switch variant {
			case "authorization":
				r.Header.Set("Authorization", "Bearer foreign")
			case "synchronizer":
				r.Header.Set("X-CSRF-Token", "foreign")
			case "purpose":
				body := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"user@example.invalid","purpose":"signin"}`
				r.Body = io.NopCloser(strings.NewReader(body))
				r.ContentLength = int64(len(body))
			}
			h, err := otphttp.NewPasswordResetSendHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 400 || s.calls != 0 {
				t.Fatal("caller changed selected Send purpose/custody", w.Code)
			}
		})
	}
}

func TestPasswordResetCompletionAndHistoricalRecovery(t *testing.T) {
	c, s, r := resetFixture(t)
	h, err := otphttp.NewPasswordResetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, resetRequest(c, s, r, false))
	var out otphttp.PasswordResetResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Completed || !out.SessionsRevoked || out.CredentialVersion != 2 || out.Recovery == nil {
		t.Fatal("committed reset withheld", w.Code, "source", s.sources, "completion", s.completed)
	}
	if s.completed != 1 || s.sources != 1 || s.last.NewPassword.Len() != 0 {
		t.Fatal("native call or borrowed secret cleanup")
	}
	recovery, err := otphttp.NewPasswordResetRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	s.sourceErr = errors.New("disposed live input must not be read for recovery")
	w = httptest.NewRecorder()
	recovery.ServeHTTP(w, resetRequest(c, s, r, true))
	if w.Code != 200 || s.recovered != 1 || s.sources != 1 || strings.Contains(w.Body.String(), `"completed":true`) || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("historical recovery retried mutation/live discovery", w.Code)
	}
}

func TestPasswordResetRejectsForeignTransportBeforeNative(t *testing.T) {
	for _, field := range []string{"userID", "purpose", "commandID", "remember", "token"} {
		t.Run(field, func(t *testing.T) {
			c, s, r := resetFixture(t)
			h, err := otphttp.NewPasswordResetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			next := resetRequest(c, s, r, false)
			var input map[string]any
			if err := json.NewDecoder(next.Body).Decode(&input); err != nil || input == nil {
				t.Fatal("decode original reset request body", err)
			}
			input[field] = "foreign"
			body, _ := json.Marshal(input)
			next.Body = io.NopCloser(bytes.NewReader(body))
			next.ContentLength = int64(len(body))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, next)
			if w.Code != 400 || s.completed != 0 || s.sources != 0 {
				t.Fatal("foreign field reached owner", w.Code)
			}
		})
	}
	for _, header := range []string{"Authorization", "Idempotency-Key", "X-CSRF-Token", "Origin"} {
		t.Run(header, func(t *testing.T) {
			c, s, r := resetFixture(t)
			h, err := otphttp.NewPasswordResetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			next := resetRequest(c, s, r, false)
			next.Header.Set(header, "foreign")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, next)
			if w.Code < 400 || s.completed != 0 || s.sources != 0 {
				t.Fatal("foreign transport reached owner", w.Code)
			}
		})
	}
}

func TestPasswordResetFailureKeepsOriginalOutcomeWithoutEffects(t *testing.T) {
	c, s, r := resetFixture(t)
	h, err := otphttp.NewPasswordResetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	s.err = identity.ForbiddenError{}
	s.result.Outcome = identity.CommitOutcomeNotCommitted
	w := httptest.NewRecorder()
	h.ServeHTTP(w, resetRequest(c, s, r, false))
	var out otphttp.PasswordResetResponse
	if w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Completed || out.SessionsRevoked || out.CredentialVersion != 0 || out.Recovery == nil || out.CommitOutcome != "not_committed" {
		t.Fatal("denial lost original recovery or disclosed effect", w.Code)
	}
}

func TestPasswordResetOriginalSourceDenialPrecedesConsumption(t *testing.T) {
	c, s, r := resetFixture(t)
	s.sourceErr = identity.ForbiddenError{}
	h, err := otphttp.NewPasswordResetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, resetRequest(c, s, r, false))
	if w.Code != http.StatusForbidden || s.sources != 1 || s.completed != 0 || strings.Contains(w.Body.String(), "original-user") {
		t.Fatal("unauthenticated original source reached consuming owner", w.Code)
	}
}

func TestPasswordResetRecoveryRejectsReplacementAndNeverRequiresDevice(t *testing.T) {
	c, s, r := resetFixture(t)
	next := resetRequest(c, s, r, true)
	// Historical possession is the original preauth cookie, not renewed device
	// validity. Only the original native recovery owner can authorize history.
	next.Header.Del("Cookie")
	for _, cookie := range r.Cookies() {
		if cookie.Name == "__Host-identity_flow" {
			next.AddCookie(cookie)
		}
	}
	h, err := otphttp.NewPasswordResetRecoveryHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, next)
	if w.Code != 200 || s.recovered != 1 || s.sources != 0 || s.completed != 0 {
		t.Fatal("history required live/device custody or retried reset", w.Code)
	}
	next = resetRequest(c, s, r, true)
	b, _ := s.result.Recovery.Bindings()
	b.Attempt.CommandID, _ = identity.NewCommandID()
	s.result.CommandID = b.Attempt.CommandID
	s.result.Recovery, _ = otp.NewPasswordResetRecovery(b)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, next)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), string(b.Attempt.CommandID)) {
		t.Fatal("replacement recovery receipt accepted", w.Code)
	}
}

func TestPasswordResetVerificationRateOutageStopsSourceAndConsumption(t *testing.T) {
	c, s, r := resetFixture(t)
	h, err := otphttp.NewPasswordResetHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.CompletionRate.Close()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, resetRequest(c, s, r, false))
	if w.Code != http.StatusServiceUnavailable || s.sources != 0 || s.completed != 0 {
		t.Fatal("rate outage admitted protected work", w.Code)
	}
}

func TestPasswordResetMalformedCommitCannotClaimRevocation(t *testing.T) {
	for _, variant := range []string{"revocation", "version", "foreign-send", "foreign-tenant", "unknown"} {
		t.Run(variant, func(t *testing.T) {
			c, s, r := resetFixture(t)
			switch variant {
			case "revocation":
				s.result.SessionsRevoked = false
			case "version":
				s.result.CredentialVersion = 0
			case "unknown":
				s.result.Outcome = identity.CommitOutcomeUnknown
			default:
				b, _ := s.result.Recovery.Bindings()
				if variant == "foreign-send" {
					b.SendCommandID, _ = identity.NewCommandID()
				} else {
					b.Attempt.TenantID = "another-tenant"
				}
				s.result.Recovery, _ = otp.NewPasswordResetRecovery(b)
			}
			h, err := otphttp.NewPasswordResetHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, resetRequest(c, s, r, false))
			var out otphttp.PasswordResetResponse
			if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Completed || out.CredentialVersion != 0 || out.SessionsRevoked || w.Header().Get("Set-Cookie") != "" {
				t.Fatal("unproven native effect disclosed", w.Code)
			}
		})
	}
}

func TestPasswordResetFeatureExecutesSelectedRoutesAndWire(t *testing.T) {
	for _, mode := range []string{"send", "complete", "recover", "denied", "unknown", "origin"} {
		t.Run(mode, func(t *testing.T) {
			c, s, r := resetFixture(t)
			f, err := otphttp.NewPasswordResetFeature(c)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := 200
			media := "application/json"
			if mode == "send" {
				want = 202
			} else {
				r = resetRequest(c, s, r, mode == "recover")
			}
			switch mode {
			case "denied":
				s.err = identity.ForbiddenError{}
				s.result.Outcome = identity.CommitOutcomeNotCommitted
				want = 403
			case "unknown":
				s.result.Outcome = identity.CommitOutcomeUnknown
				want = 503
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
				want = 403
				media = "text/plain"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want {
				t.Fatal("wrong selected response", w.Code)
			}
			parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			node := parsed.Raw()
			for _, key := range []string{"paths", r.URL.Path, "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
				var ok bool
				node, ok = node.Lookup(key)
				if !ok {
					t.Fatal("actual response absent from selected wire")
				}
			}
			response := w.Body.Bytes()
			if media == "text/plain" {
				response, _ = json.Marshal(string(response))
			}
			instance, err := parse.JSON(t.Context(), bytes.NewReader(response), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatal("actual response violates selected wire", err, report.Diagnostics())
			}
			if !strings.HasPrefix(w.Header().Get("Content-Type"), media) || w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("reset transport emitted wrong media/credentials")
			}
		})
	}
}

func TestPasswordResetFeatureDefaultOffAndConflictingSendRemainClosed(t *testing.T) {
	c, s, r := resetFixture(t)
	off, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	off.ServeHTTP(w, resetRequest(c, s, r, false))
	if w.Code != 404 || strings.Contains(string(document.JSON()), `"/v1/otp/password-reset"`) || s.completed != 0 {
		t.Fatal("unselected reset advertised/executed", w.Code)
	}
	selected, err := otphttp.NewPasswordResetFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, _, _ := sendFixture(t)
	signin, err := otphttp.NewEmailSigninSendFeature(ordinary)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{selected, signin}}); err == nil {
		t.Fatal("conflicting selected Send profiles composed")
	}
}
