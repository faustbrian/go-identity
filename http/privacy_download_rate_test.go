package identityhttp_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

const (
	privacyExportIssueOperation    = "identity.privacy-export.download-capability-issue"
	privacyExportDownloadOperation = "identity.privacy-export.download"
	privacyExportStatusOperation   = "identity.privacy-export.status"
	privacyExportCancelOperation   = "identity.privacy-export.cancel"
)

func TestPrivacyExportIPChargesSharedBudgetForEachAttempt(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	if _, err := limiter.Admit(t.Context(), facts, secretRequest(t)); err != nil {
		t.Fatal(err)
	}
	sharedIP := backend.last.Requests[0]
	commands := map[string]bool{backend.last.CommandID: true}
	for _, operation := range []string{privacyExportIssueOperation, privacyExportDownloadOperation, privacyExportDownloadOperation, privacyExportStatusOperation, privacyExportStatusOperation, privacyExportCancelOperation, privacyExportCancelOperation} {
		before := backend.calls
		out, err := limiter.AdmitPrivacyExportIP(t.Context(), facts, operation)
		debit := backend.last
		if err != nil || !out.Allowed || backend.calls != before+1 || len(debit.Requests) != 1 {
			t.Fatal("privacy export ingress did not charge exactly one shared IP dimension", operation, out, err)
		}
		if debit.CommandID == "" || commands[debit.CommandID] {
			t.Fatal("independent privacy export ingress reused a debit identity")
		}
		commands[debit.CommandID] = true
		bucket := debit.Requests[0]
		if bucket.Key != sharedIP.Key || bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute ||
			bucket.Policy.Algorithm() != ratelimit.TokenBucket || bucket.Policy.Consistency() != ratelimit.ConsistencyStrong ||
			bucket.Policy.FailureMode() != ratelimit.FailClosed || bucket.Cost != 1 {
			t.Fatal("privacy export isolated or changed the canonical secret IP budget")
		}
	}
	if _, err := limiter.AdmitPrivacyExportIP(t.Context(), safeFacts(t, "198.51.100.2"), privacyExportDownloadOperation); err != nil || backend.last.Requests[0].Key == sharedIP.Key {
		t.Fatal("distinct trusted IPs shared a bucket", err)
	}
}

func TestPrivacyExportStatusSharesVerifiedSubjectBudgetWithoutGrant(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	control := secretRequest(t)
	if _, err := limiter.Admit(t.Context(), facts, control); err != nil {
		t.Fatal(err)
	}
	sharedSubject := backend.last.Requests[1].Key
	request := identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportStatusOperation, UserID: control.UserID}
	before := backend.calls
	got, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request)
	if err != nil || !got.Allowed || backend.calls != before+1 || len(backend.last.Requests) != 1 || backend.last.Requests[0].Key != sharedSubject {
		t.Fatal("status must charge only the shared verified subject budget", got, err)
	}
	request.GrantID, request.GrantLifetime = "not-a-status-dimension", time.Minute
	_, err = limiter.AdmitPrivacyExportSubject(t.Context(), facts, request)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before+1 {
		t.Fatal("status dispatched a caller-selected grant dimension", err)
	}
}

func TestPrivacyExportCancelSharesVerifiedSubjectBudgetWithoutGrant(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	control := secretRequest(t)
	if _, err := limiter.Admit(t.Context(), facts, control); err != nil {
		t.Fatal(err)
	}
	sharedSubject := backend.last.Requests[1].Key
	request := identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportCancelOperation, UserID: control.UserID}
	before := backend.calls
	got, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request)
	if err != nil || !got.Allowed || backend.calls != before+1 || len(backend.last.Requests) != 1 || backend.last.Requests[0].Key != sharedSubject {
		t.Fatal("cancellation must charge only the shared verified subject budget", got, err)
	}
	request.GrantID, request.GrantLifetime = "not-a-cancel-dimension", time.Minute
	_, err = limiter.AdmitPrivacyExportSubject(t.Context(), facts, request)
	if !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before+1 {
		t.Fatal("cancellation dispatched a caller-selected grant dimension", err)
	}
}

func TestPrivacyExportIssueChargesOnlySharedVerifiedSubject(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	control := secretRequest(t)
	if _, err := limiter.Admit(t.Context(), facts, control); err != nil {
		t.Fatal(err)
	}
	sharedSubject := backend.last.Requests[1]
	commands := map[string]bool{backend.last.CommandID: true}
	request := identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportIssueOperation, UserID: control.UserID}
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.2"} {
		before := backend.calls
		out, err := limiter.AdmitPrivacyExportSubject(t.Context(), safeFacts(t, ip), request)
		debit := backend.last
		if err != nil || !out.Allowed || backend.calls != before+1 || len(debit.Requests) != 1 {
			t.Fatal("capability issuance did not charge only the verified subject", out, err)
		}
		if debit.CommandID == "" || commands[debit.CommandID] {
			t.Fatal("independent capability issuance reused a debit identity")
		}
		commands[debit.CommandID] = true
		bucket := debit.Requests[0]
		if bucket.Key != sharedSubject.Key || bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute ||
			bucket.Policy.Consistency() != ratelimit.ConsistencyStrong || bucket.Policy.FailureMode() != ratelimit.FailClosed || bucket.Cost != 1 {
			t.Fatal("capability issuance reset or changed the shared subject budget")
		}
	}
	request.UserID = "other-verified-subject"
	if _, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request); err != nil || backend.last.Requests[0].Key == sharedSubject.Key {
		t.Fatal("distinct verified subjects shared a budget", err)
	}
}

func TestPrivacyExportDownloadAtomicallyChargesSubjectAndOriginalGrant(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	control := secretRequest(t)
	control.ChallengeID = "verified-export-grant"
	control.ChallengeLifetime = 3 * time.Minute
	if _, err := limiter.Admit(t.Context(), facts, control); err != nil {
		t.Fatal(err)
	}
	shared := backend.last
	request := identityhttp.PrivacyExportSecretRateRequest{
		OperationID: privacyExportDownloadOperation, UserID: control.UserID,
		GrantID: control.ChallengeID, GrantLifetime: control.ChallengeLifetime,
	}
	commands := map[string]bool{shared.CommandID: true}
	for i := 0; i < 2; i++ {
		before := backend.calls
		out, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request)
		debit := backend.last
		if err != nil || !out.Allowed || backend.calls != before+1 || len(debit.Requests) != 2 {
			t.Fatal("download did not atomically admit the subject and verified grant without recounting IP", out, err)
		}
		if debit.CommandID == "" || commands[debit.CommandID] {
			t.Fatal("independent downloads reused a debit identity")
		}
		commands[debit.CommandID] = true
		if debit.Requests[0].Key != shared.Requests[1].Key || debit.Requests[1].Key != shared.Requests[2].Key {
			t.Fatal("download reset the shared subject or original grant bucket")
		}
		for dimension, bucket := range debit.Requests {
			wantCapacity, wantPeriod := uint64(10), 10*time.Minute
			if dimension == 1 {
				wantCapacity, wantPeriod = 5, request.GrantLifetime
			}
			if bucket.Policy.Capacity() != wantCapacity || bucket.Policy.Period() != wantPeriod ||
				bucket.Policy.Algorithm() != ratelimit.TokenBucket || bucket.Policy.Consistency() != ratelimit.ConsistencyStrong ||
				bucket.Policy.FailureMode() != ratelimit.FailClosed || bucket.Cost != 1 {
				t.Fatal("download changed the canonical subject or whole-original-lifetime grant policy")
			}
			if strings.Contains(bucket.Key.String(), string(request.UserID)) || strings.Contains(bucket.Key.String(), request.GrantID) {
				t.Fatal("download exposed a raw subject or grant in backend keys")
			}
		}
	}
	request.GrantID = "another-verified-export-grant"
	if _, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request); err != nil ||
		backend.last.Requests[0].Key != shared.Requests[1].Key || backend.last.Requests[1].Key == shared.Requests[2].Key {
		t.Fatal("changing the verified grant changed the subject or reused the old grant bucket", err)
	}
}

func TestPrivacyExportGrantUsesWholeOriginalLifetimeBounds(t *testing.T) {
	for _, lifetime := range []time.Duration{time.Second, 91 * time.Second, 5 * time.Minute} {
		t.Run(lifetime.String(), func(t *testing.T) {
			limiter, backend := secretLimiter(t)
			request := identityhttp.PrivacyExportSecretRateRequest{
				OperationID: privacyExportDownloadOperation, UserID: "verified-subject", GrantID: "verified-export-grant", GrantLifetime: lifetime,
			}
			out, err := limiter.AdmitPrivacyExportSubject(t.Context(), safeFacts(t, "198.51.100.1"), request)
			if err != nil || !out.Allowed || len(backend.last.Requests) != 2 || backend.last.Requests[1].Policy.Period() != lifetime {
				t.Fatal("download did not preserve the whole original grant lifetime", out, err)
			}
		})
	}
}

func TestPrivacyExportRejectsUnboundDimensionsBeforeDispatch(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	valid := identityhttp.PrivacyExportSecretRateRequest{
		OperationID: privacyExportDownloadOperation, UserID: "verified-subject", GrantID: "verified-export-grant", GrantLifetime: time.Minute,
	}
	for _, operation := range []string{"", "unknown", "identity.password.change", "identity.privacy-export.request-preview"} {
		if out, err := limiter.AdmitPrivacyExportIP(t.Context(), facts, operation); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("unsupported operation reached privacy ingress", operation, out, err)
		}
	}
	for name, modify := range map[string]func(*identityhttp.PrivacyExportSecretRateRequest){
		"unknown operation":         func(r *identityhttp.PrivacyExportSecretRateRequest) { r.OperationID = "unknown" },
		"other secret operation":    func(r *identityhttp.PrivacyExportSecretRateRequest) { r.OperationID = "identity.password.change" },
		"missing subject":           func(r *identityhttp.PrivacyExportSecretRateRequest) { r.UserID = "" },
		"invalid subject":           func(r *identityhttp.PrivacyExportSecretRateRequest) { r.UserID = "invalid\x00subject" },
		"missing grant":             func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantID = "" },
		"invalid grant":             func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantID = "invalid\x00grant" },
		"missing original lifetime": func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantLifetime = 0 },
		"negative lifetime":         func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantLifetime = -time.Second },
		"under minimum lifetime":    func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantLifetime = time.Second - time.Nanosecond },
		"over maximum lifetime":     func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantLifetime = 5*time.Minute + time.Second },
		"fractional lifetime":       func(r *identityhttp.PrivacyExportSecretRateRequest) { r.GrantLifetime = time.Second + time.Millisecond },
		"issue with grant": func(r *identityhttp.PrivacyExportSecretRateRequest) {
			r.OperationID = privacyExportIssueOperation
		},
		"issue with lifetime only": func(r *identityhttp.PrivacyExportSecretRateRequest) {
			r.OperationID, r.GrantID = privacyExportIssueOperation, ""
		},
		"issue with grant only": func(r *identityhttp.PrivacyExportSecretRateRequest) {
			r.OperationID, r.GrantLifetime = privacyExportIssueOperation, 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			request := valid
			modify(&request)
			if out, err := limiter.AdmitPrivacyExportSubject(t.Context(), facts, request); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("unbound privacy export dimension accepted", out, err)
			}
		})
	}
	if out, err := limiter.AdmitPrivacyExportIP(nil, facts, privacyExportDownloadOperation); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("nil privacy ingress context accepted", out, err)
	}
	if out, err := limiter.AdmitPrivacyExportSubject(nil, facts, valid); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("nil privacy subject context accepted", out, err)
	}
	if out, err := limiter.AdmitPrivacyExportIP(t.Context(), identityhttp.NetworkFacts{}, privacyExportDownloadOperation); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("untrusted privacy ingress facts accepted", out, err)
	}
	if out, err := limiter.AdmitPrivacyExportSubject(t.Context(), identityhttp.NetworkFacts{}, valid); out.Allowed || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("untrusted privacy subject facts accepted", out, err)
	}
	if backend.calls != 0 {
		t.Fatal("invalid privacy export inputs reached the shared backend")
	}
}

func TestPrivacyExportAdmissionFailsClosed(t *testing.T) {
	for _, phase := range []string{"IP", "issue subject", "download subject"} {
		t.Run(phase, func(t *testing.T) {
			limiter, backend := secretLimiter(t)
			facts := safeFacts(t, "198.51.100.1")
			request := identityhttp.PrivacyExportSecretRateRequest{OperationID: privacyExportIssueOperation, UserID: "verified-subject"}
			if phase == "download subject" {
				request.OperationID, request.GrantID, request.GrantLifetime = privacyExportDownloadOperation, "verified-export-grant", time.Minute
			}
			admit := func(ctx context.Context) (identityhttp.AuthRateResult, error) {
				if phase == "IP" {
					return limiter.AdmitPrivacyExportIP(ctx, facts, privacyExportDownloadOperation)
				}
				return limiter.AdmitPrivacyExportSubject(ctx, facts, request)
			}
			for _, mode := range []int{1, 2, 3, 4} {
				backend.mode = mode
				wantErr := identityhttp.ErrRateUnavailable
				if mode == 1 {
					wantErr = identityhttp.ErrRateLimited
				}
				if out, err := admit(t.Context()); out.Allowed || !errors.Is(err, wantErr) {
					t.Fatal("failed shared admission permitted privacy export continuation", mode, out, err)
				}
			}
			if phase == "download subject" {
				backend.mode = 5
				if out, err := admit(t.Context()); out.Allowed || !errors.Is(err, identityhttp.ErrRateUnavailable) {
					t.Fatal("partial atomic subject/grant decision permitted download", out, err)
				}
			}
			backend.mode = 0
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			before := backend.calls
			if out, err := admit(ctx); out.Allowed || !errors.Is(err, identityhttp.ErrRateUnavailable) || backend.calls != before {
				t.Fatal("pre-cancelled privacy admission dispatched", out, err)
			}
			ctx, cancel = context.WithCancel(t.Context())
			backend.cancel = cancel
			if out, err := admit(ctx); out.Allowed || !errors.Is(err, identityhttp.ErrRateUnavailable) {
				t.Fatal("cancelled backend continuation admitted privacy export", out, err)
			}
			backend.cancel = nil
			if err := limiter.Close(); err != nil {
				t.Fatal(err)
			}
			before = backend.calls
			if out, err := admit(t.Context()); out.Allowed || err == nil || backend.calls != before {
				t.Fatal("closed owner dispatched privacy admission", out, err)
			}
		})
	}
}
