package identityhttp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

const privacyExportRequestOperation = "identity.privacy-export.request"

func TestPrivacyExportRequestChargesSharedBudgetsOnEveryAttempt(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	control := secretRequest(t)
	if _, err := limiter.Admit(t.Context(), facts, control); err != nil {
		t.Fatal(err)
	}
	shared := backend.last
	commands := map[string]bool{shared.CommandID: true}
	request := identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportRequestOperation, UserID: control.UserID}
	for phase, admit := range map[string]func() (identityhttp.AuthRateResult, error){
		"IP": func() (identityhttp.AuthRateResult, error) {
			return limiter.AdmitPrivacyExportIP(t.Context(), facts, privacyExportRequestOperation)
		},
		"subject": func() (identityhttp.AuthRateResult, error) {
			return limiter.AdmitPrivacyExportSubject(t.Context(), facts, request)
		},
	} {
		t.Run(phase, func(t *testing.T) {
			for range 2 {
				before := backend.calls
				out, err := admit()
				debit := backend.last
				if err != nil || !out.Allowed || backend.calls != before+1 || len(debit.Requests) != 1 {
					t.Fatal("privacy request did not charge exactly its selected dimension", phase, out, err)
				}
				if debit.CommandID == "" || commands[debit.CommandID] {
					t.Fatal("privacy request reused a debit identity")
				}
				commands[debit.CommandID] = true
				want := shared.Requests[0]
				if phase == "subject" {
					want = shared.Requests[1]
				}
				bucket := debit.Requests[0]
				if bucket.Key != want.Key || bucket.Policy != want.Policy || bucket.Cost != want.Cost {
					t.Fatal("privacy request changed the shared canonical secret budget", phase)
				}
			}
		})
	}
	if _, err := limiter.AdmitPrivacyExportSubject(t.Context(), safeFacts(t, "198.51.100.2"), request); err != nil || backend.last.Requests[0].Key != shared.Requests[1].Key {
		t.Fatal("privacy request reset the authenticated subject budget on another IP", err)
	}
	request.UserID = "other-verified-subject"
	if _, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request); err != nil || backend.last.Requests[0].Key == shared.Requests[1].Key {
		t.Fatal("distinct verified subjects shared a privacy request budget", err)
	}
}

func TestPrivacyExportRequestRejectsGrantDimensionsBeforeDispatch(t *testing.T) {
	limiter, backend := secretLimiter(t)
	for _, request := range []identityhttp.PrivacyExportSecretRateRequest{
		{OperationID: privacyExportRequestOperation},
		{OperationID: privacyExportRequestOperation, UserID: "verified-subject", GrantID: "synthetic-grant"},
		{OperationID: privacyExportRequestOperation, UserID: "verified-subject", GrantLifetime: time.Minute},
		{OperationID: privacyExportRequestOperation, UserID: "verified-subject", GrantID: "synthetic-grant", GrantLifetime: time.Minute},
	} {
		out, err := limiter.AdmitPrivacyExportSubject(t.Context(), safeFacts(t, "198.51.100.1"), request)
		if out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != 0 {
			t.Fatal("privacy request dispatched an unbound subject or grant dimension", out, err)
		}
	}
}

func TestPrivacyExportRequestAdmissionFailsClosed(t *testing.T) {
	for _, phase := range []string{"IP", "subject"} {
		t.Run(phase, func(t *testing.T) {
			limiter, backend := secretLimiter(t)
			facts := safeFacts(t, "198.51.100.1")
			admit := func(ctx context.Context) (identityhttp.AuthRateResult, error) {
				if phase == "IP" {
					return limiter.AdmitPrivacyExportIP(ctx, facts, privacyExportRequestOperation)
				}
				return limiter.AdmitPrivacyExportSubject(ctx, facts, identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportRequestOperation, UserID: "verified-subject"})
			}
			for _, mode := range []int{1, 2, 3, 4} {
				backend.mode = mode
				want := identityhttp.ErrRateUnavailable
				if mode == 1 {
					want = identityhttp.ErrRateLimited
				}
				if out, err := admit(t.Context()); out.Allowed || !errors.Is(err, want) {
					t.Fatal("privacy request did not fail closed on shared admission failure", mode, out, err)
				}
			}
			backend.mode = 0
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			before := backend.calls
			if out, err := admit(ctx); out.Allowed || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before {
				t.Fatal("cancelled privacy request dispatched admission", out, err)
			}
		})
	}
}
