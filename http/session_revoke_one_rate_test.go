package identityhttp_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

type sessionRevokeOneSubjectRate interface {
	AdmitSessionRevokeOneSubject(context.Context, identityhttp.NetworkFacts, identity.UserID) (identityhttp.AuthRateResult, error)
}

func sessionRevokeSubjectRate(t *testing.T, limiter *identityhttp.KeyedSecretRateLimiter) sessionRevokeOneSubjectRate {
	t.Helper()
	port, ok := any(limiter).(sessionRevokeOneSubjectRate)
	if !ok {
		t.Fatal("session revocation has no exact keyless authenticated-subject admission")
	}
	return port
}

func TestSessionRevokeOneRateChargesEveryAttemptAgainstExistingSharedBuckets(t *testing.T) {
	limiter, backend := secretLimiter(t)
	rate := sessionRevokeSubjectRate(t, limiter)
	facts := safeFacts(t, "198.51.100.1")
	control := secretRequest(t)
	if _, err := limiter.Admit(t.Context(), facts, control); err != nil {
		t.Fatal(err)
	}
	shared := backend.last
	commands := map[string]bool{shared.CommandID: true}
	for range 2 {
		if out, err := limiter.AdmitInspectionIP(t.Context(), facts, "identity.session.revoke-one"); err != nil || !out.Allowed || len(backend.last.Requests) != 1 || backend.last.Requests[0].Key != shared.Requests[0].Key {
			t.Fatal("revoke ingress did not charge only the existing shared IP bucket", err)
		}
		if commands[backend.last.CommandID] {
			t.Fatal("repeated revoke ingress reused an earlier debit")
		}
		commands[backend.last.CommandID] = true
		if out, err := rate.AdmitSessionRevokeOneSubject(t.Context(), facts, control.UserID); err != nil || !out.Allowed || len(backend.last.Requests) != 1 || backend.last.Requests[0].Key != shared.Requests[1].Key {
			t.Fatal("revoke subject admission added IP/challenge or an independent subject bucket", err)
		}
		request := backend.last.Requests[0]
		if request.Policy.Capacity() != 10 || request.Policy.Period() != 10*time.Minute || request.Cost != 1 || strings.Contains(request.Key.String(), string(control.UserID)) || commands[backend.last.CommandID] {
			t.Fatal("revoke subject admission changed fixed policy, disclosed identity or reused a debit")
		}
		commands[backend.last.CommandID] = true
	}
	before := backend.calls
	control.OperationID = "identity.session.revoke-one"
	if _, err := limiter.Admit(t.Context(), facts, control); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
		t.Fatal("repeat revocation accepted a client-keyed debit", err)
	}
	if _, err := rate.AdmitSessionRevokeOneSubject(t.Context(), facts, "another-user"); err != nil || backend.last.Requests[0].Key == shared.Requests[1].Key {
		t.Fatal("different verified subjects shared a subject bucket", err)
	}
}

func TestSessionRevokeOneSubjectRateFailsClosed(t *testing.T) {
	limiter, backend := secretLimiter(t)
	rate := sessionRevokeSubjectRate(t, limiter)
	facts := safeFacts(t, "198.51.100.1")
	for _, test := range []struct {
		name  string
		ctx   context.Context
		facts identityhttp.NetworkFacts
		user  identity.UserID
	}{
		{"nil context", nil, facts, "verified-user"},
		{"invalid network", t.Context(), identityhttp.NetworkFacts{}, "verified-user"},
		{"empty subject", t.Context(), facts, ""},
		{"invalid subject", t.Context(), facts, "invalid\nsubject"},
		{"overlong subject", t.Context(), facts, identity.UserID(strings.Repeat("u", 129))},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := backend.calls
			if out, err := rate.AdmitSessionRevokeOneSubject(test.ctx, test.facts, test.user); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
				t.Fatal("invalid subject admission dispatched or succeeded", err)
			}
		})
	}
	for _, mode := range []int{1, 2, 3, 4} {
		backend.mode = mode
		want := identityhttp.ErrRateUnavailable
		if mode == 1 {
			want = identityhttp.ErrRateLimited
		}
		if out, err := rate.AdmitSessionRevokeOneSubject(t.Context(), facts, "verified-user"); out.Allowed || !errors.Is(err, want) {
			t.Fatal("failed subject debit admitted revocation", err)
		}
	}
	backend.mode = 0
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	before := backend.calls
	if out, err := rate.AdmitSessionRevokeOneSubject(canceled, facts, "verified-user"); out.Allowed || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before {
		t.Fatal("canceled subject admission dispatched or succeeded", err)
	}
	if err := limiter.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := rate.AdmitSessionRevokeOneSubject(t.Context(), facts, "verified-user"); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
		t.Fatal("closed subject admission dispatched or succeeded", err)
	}
}
