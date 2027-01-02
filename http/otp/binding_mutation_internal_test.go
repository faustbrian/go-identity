package otphttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// custodyRow arms the request's attempt as the native handler would, then
// writes the given status and body through the signin custody pipeline.
type custodyRow struct {
	name   string
	arm    func(a *signinAttempt, live context.Context)
	status int
	// want is the exact delivered status, cookie, synchronizer and proof.
	wantStatus                    int
	wantCookie, wantCSRF, wantMFA string
}

func serveCustody(t *testing.T, row custodyRow) *httptest.ResponseRecorder {
	t.Helper()
	p := &signinPipeline{pipeline: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := signinAttemptFor(r)
		row.arm(a, r.Context())
		w.WriteHeader(row.status)
		_, _ = w.Write([]byte("{}\n"))
	})}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil))
	return w
}

func cancelled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func armChallenge(a *signinAttempt, ctx context.Context, fresh func() bool) {
	a.ctx = ctx
	a.challenge = strings.Repeat("P", 40)
	a.deliveryFresh = fresh
	a.out.ChallengeRequired, a.out.ChallengeID, a.out.ChallengeMethod = true, "AAAAAAAAAAAAAAAAAAAAAQ", "totp"
}

func always() bool { return true }
func never() bool  { return false }

func TestSigninCustodyDeliversOnlyALiveFreshTuple(t *testing.T) {
	proof := strings.Repeat("P", 40)
	rows := []custodyRow{
		{"live challenge", func(a *signinAttempt, ctx context.Context) { armChallenge(a, ctx, always) }, 200, 200, "", "", proof},
		{"challenge after cancellation", func(a *signinAttempt, _ context.Context) { armChallenge(a, cancelled(), always) }, 200, 503, "", "", ""},
		{"challenge without a freshness check", func(a *signinAttempt, ctx context.Context) { armChallenge(a, ctx, nil) }, 200, 503, "", "", ""},
		{"stale challenge", func(a *signinAttempt, ctx context.Context) { armChallenge(a, ctx, never) }, 200, 503, "", "", ""},
		{"challenge decided once", func(a *signinAttempt, ctx context.Context) {
			// Freshness is judged once when the status is decided; expiry after
			// that point must not re-evaluate and withdraw the armed proof.
			calls := 0
			armChallenge(a, ctx, func() bool { calls++; return calls == 1 })
		}, 200, 200, "", "", proof},
		{"proof without a required challenge", func(a *signinAttempt, ctx context.Context) {
			a.ctx, a.challenge, a.deliveryFresh = ctx, proof, always
		}, 200, 200, "", "", ""},
		{"proof beside a sign-in without credentials", func(a *signinAttempt, ctx context.Context) {
			armChallenge(a, ctx, always)
			a.out.SignedIn = true
		}, 200, 200, "", "", ""},
		{"historical challenge", func(a *signinAttempt, ctx context.Context) {
			armChallenge(a, ctx, always)
			a.historical = true
		}, 200, 200, "", "", ""},
		{"live sign-in", func(a *signinAttempt, ctx context.Context) {
			a.ctx, a.out.SignedIn, a.cookie, a.csrf = ctx, true, "session=1", "synchronizer"
		}, 200, 200, "session=1", "synchronizer", ""},
		{"credentials without a sign-in", func(a *signinAttempt, ctx context.Context) {
			a.ctx, a.cookie, a.csrf = ctx, "session=1", "synchronizer"
		}, 200, 200, "", "", ""},
		{"sign-in after cancellation", func(a *signinAttempt, _ context.Context) {
			a.ctx, a.out.SignedIn, a.cookie, a.csrf = cancelled(), true, "session=1", "synchronizer"
		}, 200, 200, "", "", ""},
		{"sign-in without a synchronizer", func(a *signinAttempt, ctx context.Context) {
			a.ctx, a.out.SignedIn, a.cookie = ctx, true, "session=1"
		}, 200, 200, "", "", ""},
	}
	for _, row := range rows {
		w := serveCustody(t, row)
		if w.Code != row.wantStatus || w.Header().Get("Set-Cookie") != row.wantCookie || w.Header().Get("X-CSRF-Token") != row.wantCSRF || w.Header().Get("X-MFA-Token") != row.wantMFA {
			t.Fatal("custody delivered the wrong tuple", row.name, w.Code, w.Header())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("custody lost its response protection", row.name)
		}
	}
}

func TestSigninRateErrorRefusesADeniedResultWithoutError(t *testing.T) {
	if err := signinRateError(identityhttp.AuthRateResult{}, nil); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("a refused budget without an error was admitted", err)
	}
	if err := signinRateError(identityhttp.AuthRateResult{Allowed: true}, nil); err != nil {
		t.Fatal("an allowed budget was refused", err)
	}
}

func TestSigninPendingOutcomeRefusesTheInvalidInputSentinel(t *testing.T) {
	if code, retry, ok := signinPendingOutcome(identity.CommitOutcomeUnknown, 0, identityhttp.ErrInvalidInput); ok || code != "" || retry != 0 {
		t.Fatal("an invalid-input refusal became pending", code, retry, ok)
	}
}

func TestSameSigninOwnerRefusesTwoNilOwners(t *testing.T) {
	if sameSigninOwner(nil, nil) {
		t.Fatal("two absent owners were the same owner")
	}
}
