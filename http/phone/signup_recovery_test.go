package phonehttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/otp"
)

func serveSignupRecovery(t *testing.T, f signupFeatureFixture, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := newSignupRecoveryHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSignupRecoveryStopsAtFailedIPAdmission(t *testing.T) {
	for _, mode := range []string{"limited", "error", "unknown", "panic"} {
		t.Run(mode, func(t *testing.T) {
			f, r, native := signupRecoverySelectionFixture(t)
			budget := &signupVerifyBudget{events: f.verifyEvents, phase: 1, mode: mode}
			rate, err := identityhttp.NewChallengeVerificationRateLimiter(identityhttp.ChallengeVerificationRateConfig{Shared: budget, Namespace: "signup-history", Key: [32]byte{9}, Now: f.config.Now, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rate.Close() })
			f.config.VerificationRate = rate
			native.recover = func(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error) {
				t.Fatal("failed IP admission reached native history")
				return otp.SigninResult{}, nil
			}
			w := serveSignupRecovery(t, f, r)
			status := http.StatusServiceUnavailable
			if mode == "limited" {
				status = http.StatusTooManyRequests
			}
			if w.Code != status || len(budget.requests) != 1 || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("failed admission was retried, ignored or delivered credentials")
			}
		})
	}
}

func TestSignupRecoveryReturnsCodeFreeOriginalHistoryWithoutLiveSource(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "not-committed", true: "committed"}[committed], func(t *testing.T) {
			f, r, owner := signupRecoverySelectionFixture(t)
			calls := 0
			original := owner.recover
			owner.recover = func(ctx context.Context, request otp.SigninRecoveryRequest) (otp.SigninResult, error) {
				calls++
				out, err := original(ctx, request)
				if !committed {
					out.SessionID, out.Issuance.CommitOutcome = "", identity.CommitOutcomeNotCommitted
				}
				return out, err
			}
			// These callbacks are executable-only; recovery must not consult them.
			owner.SignupVerifier = nil
			w := serveSignupRecovery(t, f, r)
			var out signupVerifyResponse
			want := map[bool]string{false: "not_committed", true: "committed"}[committed]
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || out.Verified || out.CommitOutcome != want || out.CommandID == "" || out.Recovery == nil || (out.SessionID != "") != committed || calls != 1 {
				t.Fatalf("original recovery lost its exact historical outcome: status=%d", w.Code)
			}
			if len(*f.verifyEvents) != 1 || (*f.verifyEvents)[0] != "rate1" || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatal("history compared a code, charged a challenge or delivered credentials")
			}
		})
	}
}

func TestSignupRecoveryReturnsOriginalDeniedReceiptWithPreservedForbidden(t *testing.T) {
	f, r, owner := signupRecoverySelectionFixture(t)
	original := owner.recover
	var expected VerificationRecovery
	owner.recover = func(ctx context.Context, request otp.SigninRecoveryRequest) (otp.SigninResult, error) {
		out, _ := original(ctx, request)
		binding, _ := request.Recovery.Bindings()
		expected = recoveryWire(otp.CheckRecoveryBindings(binding))
		out.Issuance.CommitOutcome, out.SessionID = identity.CommitOutcomeNotCommitted, ""
		// The native coordinator intentionally preserves the original denied
		// class as Forbidden alongside its authenticated, retained receipt.
		return out, identity.ForbiddenError{}
	}
	owner.SignupVerifier = nil
	w := serveSignupRecovery(t, f, r)
	var out signupVerifyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || out.Verified || out.CommitOutcome != "not_committed" || out.CommandID != expected.Attempt.CommandID || out.Recovery == nil || *out.Recovery != expected || out.SessionID != "" {
		t.Fatalf("authenticated original denial was not returned as code-free history: status=%d", w.Code)
	}
	if len(*f.verifyEvents) != 1 || (*f.verifyEvents)[0] != "rate1" || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
		t.Fatal("original denied history charged a challenge or delivered credentials")
	}
}

func TestSignupRecoveryRejectsForbiddenWithoutExactCredentialFreeDeniedReceipt(t *testing.T) {
	for _, mode := range []string{"no-receipt", "wrong-command", "wrong-recovery", "fresh", "unknown", "committed", "unavailable", "cancelled", "cancel-context", "conflict", "wrong-type", "joined-unavailable", "session", "token", "csrf", "cookie"} {
		t.Run(mode, func(t *testing.T) {
			f, r, owner := signupRecoverySelectionFixture(t)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			original := owner.recover
			owner.recover = func(ctx context.Context, request otp.SigninRecoveryRequest) (otp.SigninResult, error) {
				out, _ := original(ctx, request)
				out.Issuance.CommitOutcome, out.SessionID = identity.CommitOutcomeNotCommitted, ""
				var err error = identity.ForbiddenError{}
				switch mode {
				case "no-receipt":
					out = otp.SigninResult{}
				case "wrong-command":
					out.Issuance.CommandID = "AgICAgICAgICAgICAgICAg"
				case "wrong-recovery":
					binding, _ := out.Recovery.Bindings()
					binding.ExpectedVersion++
					out.Recovery, _ = otp.NewSigninRecovery(binding)
				case "fresh":
					out.Issuance.Replayed = false
				case "unknown":
					out.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
				case "committed":
					out.Issuance.CommitOutcome, out.SessionID = identity.CommitOutcomeCommitted, "original-session"
				case "unavailable":
					err = identity.UnavailableError{}
				case "cancelled":
					err = identity.CancelledError{}
				case "cancel-context":
					cancel()
				case "conflict":
					err = identity.ConflictError{}
				case "wrong-type":
					err = errors.New("denied")
				case "joined-unavailable":
					err = errors.Join(identity.ForbiddenError{}, identity.UnavailableError{})
				case "session":
					out.SessionID = "unexpected-session"
				case "token":
					_, fresh := signupVerifyResult(t)
					out.Issuance.Token = fresh.Issuance.Token
				case "csrf":
					_, fresh := signupVerifyResult(t)
					out.CSRFToken = fresh.CSRFToken
				case "cookie":
					out.Issuance.Cookie.Value = "unexpected-credential"
				}
				return out, err
			}
			w := serveSignupRecovery(t, f, r)
			var out signupVerifyResponse
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusServiceUnavailable || out.Verified || out.SessionID != "" || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("unproven or credential-bearing denial became resolved history: status=%d", w.Code)
			}
		})
	}
}

func TestSignupRecoveryRejectsAlternativeProofAndReplacementInputBeforeNative(t *testing.T) {
	for _, mode := range []string{"csrf", "authorization", "no-flow-cookie", "no-device", "foreign-origin", "extra-code", "replacement-user", "replacement-remember", "wrong-method", "no-method", "null-recovery", "wrong-tenant", "duplicate-method", "idempotency", "query"} {
		t.Run(mode, func(t *testing.T) {
			f, r, owner := signupRecoverySelectionFixture(t)
			owner.recover = func(context.Context, otp.SigninRecoveryRequest) (otp.SigninResult, error) {
				t.Fatal("invalid transport reached native history")
				return otp.SigninResult{}, nil
			}
			wire, _ := io.ReadAll(r.Body)
			var fields map[string]any
			_ = json.Unmarshal(wire, &fields)
			status := 400
			switch mode {
			case "csrf":
				r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
			case "authorization":
				r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43))
			case "no-flow-cookie", "no-device":
				cookies := r.Cookies()
				r.Header.Del("Cookie")
				for _, cookie := range cookies {
					if mode == "no-flow-cookie" && cookie.Name != "__Host-identity_flow" || mode == "no-device" && cookie.Name != "__Host-identity_device" {
						r.AddCookie(cookie)
					}
				}
			case "foreign-origin":
				r.Header.Set("Origin", "https://foreign.example")
				status = 403
			case "extra-code":
				fields["code"] = "123456"
			case "replacement-user":
				fields["userID"] = "replacement"
			case "replacement-remember":
				fields["remember"] = true
			case "wrong-method":
				fields["method"] = "phone-password"
			case "no-method":
				delete(fields, "method")
			case "null-recovery":
				fields["recovery"] = nil
			case "wrong-tenant":
				fields["recovery"].(map[string]any)["attempt"].(map[string]any)["tenantID"] = "tenant-b"
			case "idempotency":
				r.Header.Set("Idempotency-Key", "not-a-retry")
			case "query":
				r.URL.RawQuery = "attempt=other"
				r.RequestURI += "?attempt=other"
			}
			wire, _ = json.Marshal(fields)
			if mode == "duplicate-method" {
				wire = append([]byte(`{"method":"phone-signup",`), wire[1:]...)
			}
			r.Body, r.ContentLength = body(string(wire)), int64(len(wire))
			w := serveSignupRecovery(t, f, r)
			if w.Code != status || len(*f.verifyEvents) != 0 || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("alternative recovery authority was not denied before native admission: status=%d", w.Code)
			}
		})
	}
}

func TestSignupRecoveryWithholdsUnresolvedOrSubstitutedNativeHistory(t *testing.T) {
	for _, mode := range []string{"unknown", "error", "cancel", "fresh", "wrong-command", "wrong-version", "wrong-session", "noncommitted-session"} {
		t.Run(mode, func(t *testing.T) {
			f, r, owner := signupRecoverySelectionFixture(t)
			ctx, cancel := context.WithCancel(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
			original := owner.recover
			owner.recover = func(ctx context.Context, request otp.SigninRecoveryRequest) (otp.SigninResult, error) {
				out, err := original(ctx, request)
				switch mode {
				case "unknown":
					out.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
				case "error":
					err = errors.New("private native history diagnostic")
				case "cancel":
					cancel()
				case "fresh":
					out.Issuance.Replayed = false
				case "wrong-command":
					out.Issuance.CommandID = "AgICAgICAgICAgICAgICAg"
				case "wrong-version":
					b, _ := out.Recovery.Bindings()
					b.ExpectedVersion++
					out.Recovery, _ = otp.NewSigninRecovery(b)
				case "wrong-session":
					out.SessionID = "not a session"
				case "noncommitted-session":
					out.Issuance.CommitOutcome = identity.CommitOutcomeNotCommitted
				}
				return out, err
			}
			w := serveSignupRecovery(t, f, r)
			var out signupVerifyResponse
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 503 || out.Verified || out.SessionID != "" || len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" || strings.Contains(w.Body.String(), "private") {
				t.Fatal("unresolved native history became success or disclosed replacement state")
			}
		})
	}
}

func TestSignupRecoveryPreservesShorterCallerDeadline(t *testing.T) {
	f, r, owner := signupRecoverySelectionFixture(t)
	deadline := time.Now().Add(500 * time.Millisecond)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	r = r.WithContext(ctx)
	original := owner.recover
	owner.recover = func(ctx context.Context, request otp.SigninRecoveryRequest) (otp.SigninResult, error) {
		actual, _ := ctx.Deadline()
		if !actual.Equal(deadline) {
			t.Error("recovery extended the original caller deadline")
		}
		return original(ctx, request)
	}
	if w := serveSignupRecovery(t, f, r); w.Code != 200 {
		t.Fatal("bounded original history failed")
	}
}

func TestSignupRecoveryDoesNotRequireOriginalChallengeToRemainLive(t *testing.T) {
	f, r, owner := signupRecoverySelectionFixture(t)
	// Original verification's challenge and five-minute flow have elapsed;
	// the signed device still has its original one-hour lifetime. The native
	// historical owner, not a fresh source lease, must authenticate the cookie.
	later := f.config.Now().Add(10 * time.Minute)
	f.config.Now = func() time.Time { return later }
	owner.SignupVerifier = nil
	if w := serveSignupRecovery(t, f, r); w.Code != http.StatusOK {
		t.Fatal("original elapsed challenge blocked code-free historical recovery")
	}
}
