package identityhttp_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSelfRevokeSetSelectionRequiresOriginalStoredSynchronizer(t *testing.T) {
	stored := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	for _, operation := range []string{"identity.session.revoke-other", "identity.session.revoke-all"} {
		config := identityhttp.CanonicalOperationConfig{Owner: "identity/session", OperationID: operation, Handler: http.NotFoundHandler(), MaximumSerializedBytes: 4096, CSRF: stored}
		if _, err := identityhttp.NewCanonicalOperation(config); err != nil {
			t.Fatal("original stored synchronizer cannot compose selected self revoke-set", operation, err)
		}
		for _, policy := range []identityhttp.CSRFPolicy{
			{Mode: identityhttp.CSRFNone},
			{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny},
			{Mode: identityhttp.CSRFSessionOriginAndToken, TokenHeader: "X-CSRF-Token", TokenMaximumAge: time.Minute, RefererFallback: identityhttp.RefererFallbackDeny},
			{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-Other", RefererFallback: identityhttp.RefererFallbackDeny},
			{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackSameOriginHTTPS},
		} {
			config.CSRF = policy
			if _, err := identityhttp.NewCanonicalOperation(config); err == nil {
				t.Fatal("self-service set admitted another transport authority", operation)
			}
		}
	}
}

func TestSelfRevokeSetSubjectAdmissionUsesSharedBudgetAndFreshAttempts(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	var subjectKey, originalCommand string
	for _, operation := range []string{"identity.session.revoke-other", "identity.session.revoke-other", "identity.session.revoke-all"} {
		if out, err := limiter.AdmitInspectionIP(t.Context(), facts, operation); err != nil || !out.Allowed || len(backend.last.Requests) != 1 {
			t.Fatal("set attempt did not debit shared IP before subject admission", operation, err)
		}
		out, err := limiter.AdmitSessionRevokeSetSubject(t.Context(), facts, "original-user", operation)
		if err != nil || !out.Allowed || len(backend.last.Requests) != 1 || backend.last.Requests[0].Policy.Capacity() != 10 || backend.last.Requests[0].Policy.Period() != 10*time.Minute {
			t.Fatal("set subject did not debit only the existing secret budget", operation, err)
		}
		key := backend.last.Requests[0].Key.String()
		if subjectKey != "" && subjectKey != key || originalCommand != "" && originalCommand == backend.last.CommandID {
			t.Fatal("repeat changed subject budget or reused admission")
		}
		subjectKey, originalCommand = key, backend.last.CommandID
	}
	mutation := secretRequest(t)
	mutation.UserID, mutation.ChallengeID, mutation.ChallengeLifetime = "original-user", "", 0
	if out, err := limiter.Admit(t.Context(), facts, mutation); err != nil || !out.Allowed || len(backend.last.Requests) != 2 || backend.last.Requests[1].Key.String() != subjectKey {
		t.Fatal("self revoke-set created an independent subject budget", err)
	}
	before := backend.calls
	if _, err := limiter.AdmitSessionRevokeSetSubject(t.Context(), facts, "original-user", "identity.admin.session-revoke-all"); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
		t.Fatal("self-service admission widened to administrator authority")
	}
}
