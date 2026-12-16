package phonehttp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	"github.com/faustbrian/go-identity/session"
)

// The native port is the HTTP contract boundary; actual durable recovery is
// exercised separately by the native and Reference PostgreSQL consumers.
type signupRecoveryNative struct {
	phone.SignupVerifier
	recover func(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error)
}

// trackedSignupEnrollment counts every call into the explicit enrollment
// owners. The count is defense in depth: a request the enrollment parser
// rejects never reaches an owner, so each test's status check remains the
// primary proof that signup recovery kept its own route.
type trackedSignupEnrollment struct {
	owner *signupFeatureEnrollment
	calls int
}

func (o *trackedSignupEnrollment) SendVerification(ctx context.Context, r phone.EnrollmentRequest) (phone.EnrollmentResult, error) {
	o.calls++
	return o.owner.SendVerification(ctx, r)
}

func (o *trackedSignupEnrollment) Verify(ctx context.Context, r phone.VerificationRequest) (phone.VerificationResult, error) {
	o.calls++
	return o.owner.Verify(ctx, r)
}

func (o *trackedSignupEnrollment) RecoverVerification(ctx context.Context, r phone.VerificationRecoveryRequest) (phone.VerificationResult, error) {
	o.calls++
	return o.owner.RecoverVerification(ctx, r)
}

func (o *trackedSignupEnrollment) PhoneVerificationSession(ctx context.Context, tenant identity.TenantID, flow otp.SendFlow) (session.Session, error) {
	o.calls++
	return o.owner.PhoneVerificationSession(ctx, tenant, flow)
}

func (o *trackedSignupEnrollment) PhoneEnrollmentDestination(ctx context.Context, r phone.EnrollmentRequest) (phone.Number, error) {
	o.calls++
	return o.owner.PhoneEnrollmentDestination(ctx, r)
}

func (o *trackedSignupEnrollment) PhoneVerificationLifetime(ctx context.Context, r phone.VerificationRequest) (time.Duration, error) {
	o.calls++
	return o.owner.PhoneVerificationLifetime(ctx, r)
}

func (o *trackedSignupEnrollment) Reauthentication(ctx context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	o.calls++
	return o.owner.Reauthentication(ctx, id)
}

// trackedSignupSelectionEnrollment selects the combined enrollment profile
// with every enrollment owner routed through one call counter. The returned
// request carries the enrollment session cookie and CSRF token.
func trackedSignupSelectionEnrollment(t *testing.T, f signupFeatureFixture) (VerificationConfig, *trackedSignupEnrollment, *http.Request) {
	t.Helper()
	c, owner, r := signupFeatureEnrollmentFixture(t, f)
	tracked := &trackedSignupEnrollment{owner: owner}
	c.Service, c.Source, c.Proofs = tracked, tracked, tracked
	return c, tracked, r
}

func TestSignupRecoverySelectionKeepsExplicitSignupWithAmbientSessionCookie(t *testing.T) {
	f, r, _ := signupRecoverySelectionFixture(t)
	cookie, _ := f.config.SessionCookie.DeletionAttributes()
	r.AddCookie(&http.Cookie{Name: cookie.Name, Value: "ambient-session"})
	enrollment, owner, _ := trackedSignupSelectionEnrollment(t, f)
	h, _ := documentedSignupFeature(t, f.config, &enrollment)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || owner.calls != 0 || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("ambient session redirected explicit original signup history into enrollment")
	}
}

func TestSignupRecoverySelectionNeverFallsBackAcrossProofProfiles(t *testing.T) {
	for _, mode := range []string{"no-selector", "unknown-selector", "duplicate-selector", "csrf-mixed", "session-only"} {
		t.Run(mode, func(t *testing.T) {
			f, r, native := signupRecoverySelectionFixture(t)
			native.recover = func(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error) {
				t.Fatal("invalid or unselected signup proof reached native history")
				return otp.SigninResult{}, nil
			}
			enrollment, _, sessionRequest := trackedSignupSelectionEnrollment(t, f)
			wire, _ := io.ReadAll(r.Body)
			var fields map[string]any
			_ = json.Unmarshal(wire, &fields)
			switch mode {
			case "no-selector":
				delete(fields, "method")
			case "unknown-selector":
				fields["method"] = "enrollment"
			case "csrf-mixed":
				r.Header.Set("X-CSRF-Token", "mixed-proof")
			case "session-only":
				r.Header.Del("Cookie")
				for _, cookie := range sessionRequest.Cookies() {
					if cookie.Name != "__Host-identity_flow" {
						r.AddCookie(cookie)
					}
				}
			}
			wire, _ = json.Marshal(fields)
			if mode == "duplicate-selector" {
				wire = append([]byte(`{"method":"phone-signup",`), wire[1:]...)
			}
			r.Body, r.ContentLength = body(string(wire)), int64(len(wire))
			h, _ := documentedSignupFeature(t, f.config, &enrollment)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			status := http.StatusBadRequest
			if mode == "no-selector" {
				status = http.StatusForbidden // The original enrollment synchronizer is missing.
			}
			if w.Code != status || len(*f.verifyEvents) != 0 || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("ambiguous proof mode was not rejected without fallback: status=%d", w.Code)
			}
		})
	}
}

func (s *signupRecoveryNative) RecoverVerify(ctx context.Context, r otp.SigninRecoveryRequest) (otp.SigninResult, error) {
	return s.recover(ctx, r)
}

func signupRecoverySelectionFixture(t *testing.T) (signupFeatureFixture, *http.Request, *signupRecoveryNative) {
	t.Helper()
	f := newSignupFeatureFixture(t)
	f.config.Network.Limits.MaximumFields = 64
	_, issued := signupVerifyResult(t)
	original, err := issued.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	owner := &signupRecoveryNative{SignupVerifier: f.config.SignupVerify}
	owner.recover = func(ctx context.Context, r otp.SigninRecoveryRequest) (otp.SigninResult, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("signup history did not retain the bounded request context")
		}
		binding, err := r.Recovery.Bindings()
		kind, flow, _, flowErr := r.Flow.Bindings()
		if err != nil || binding != original || r.Validate() != nil || r.UserID != "" ||
			r.Caller.Request.Action != "identity.phone.verify" || r.Caller.Request.Subject.ID != "phone-signup-ingress" ||
			flowErr != nil || kind != otp.FlowAuthorizationPreAuthTransaction || flow != "AQEBAQEBAQEBAQEBAQEBAQ" {
			t.Error("signup history replaced original command, attempt, version or cookie scope")
		}
		return otp.SigninResult{SessionID: "original-session", Recovery: r.Recovery,
			Issuance: session.IssueResult{CommandID: original.Attempt.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, Replayed: true}}, nil
	}
	f.config.SignupVerify = owner
	r := f.verifyRequest
	r.URL.Path, r.RequestURI = "/v1/phone/verify/recover", "/v1/phone/verify/recover"
	wire, err := json.Marshal(struct {
		Method   string               `json:"method"`
		FlowID   string               `json:"flowID"`
		Recovery VerificationRecovery `json:"recovery"`
	}{"phone-signup", "AQEBAQEBAQEBAQEBAQEBAQ", recoveryWire(otp.CheckRecoveryBindings(original))})
	if err != nil {
		t.Fatal(err)
	}
	r.Body, r.ContentLength = body(string(wire)), int64(len(wire))
	return f, r, owner
}

func TestSignupRecoverySelectionReconcilesOriginalHistoryThroughCanonicalRoute(t *testing.T) {
	for _, combined := range []bool{false, true} {
		t.Run(map[bool]string{false: "signup-only", true: "combined"}[combined], func(t *testing.T) {
			f, r, _ := signupRecoverySelectionFixture(t)
			var enrollment *VerificationConfig
			if combined {
				c, _, _ := signupFeatureEnrollmentFixture(t, f)
				enrollment = &c
			}
			h, _ := documentedSignupFeature(t, f.config, enrollment)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var out signupVerifyResponse
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || out.Verified || out.CommitOutcome != "committed" || out.CommandID == "" || out.SessionID != "original-session" || out.Recovery == nil {
				t.Fatalf("original public signup history is not available through its canonical operation: status=%d", w.Code)
			}
			if len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Cache-Control") != "no-store" || len(*f.verifyEvents) != 1 || (*f.verifyEvents)[0] != "rate1" {
				t.Fatal("history compared a code, renewed custody or redelivered credentials")
			}
		})
	}
}
