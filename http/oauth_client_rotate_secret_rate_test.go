package identityhttp_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

func TestOAuthClientRotateSecretSharesKeyedSecretRateCustody(t *testing.T) {
	limiter, backend := secretLimiter(t)
	facts := safeFacts(t, "198.51.100.1")
	r := secretRequest(t)
	if _, err := limiter.Admit(t.Context(), facts, r); err != nil {
		t.Fatal(err)
	}
	shared := backend.last
	r.OperationID = "identity.oauth-server.client-rotate-secret"
	if out, err := limiter.Admit(t.Context(), facts, r); err != nil || !out.Allowed {
		t.Fatal("original keyed client rotation denied", err)
	}
	rotation := backend.last
	if rotation.CommandID == "" || rotation.CommandID == shared.CommandID || len(rotation.Requests) != 2 {
		t.Fatal("rotation lost distinct original command or added a budget")
	}
	for i, bucket := range rotation.Requests {
		if bucket.Key != shared.Requests[i].Key || bucket.Cost != 1 || bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute || bucket.Policy.Algorithm() != ratelimit.TokenBucket || bucket.Policy.Consistency() != ratelimit.ConsistencyStrong || bucket.Policy.FailureMode() != ratelimit.FailClosed {
			t.Fatal("rotation reset or changed shared secret budgets")
		}
	}
	r.IdempotencyKey = secretRequest(t).IdempotencyKey
	if _, err := limiter.Admit(t.Context(), facts, r); err != nil || backend.last.CommandID != rotation.CommandID {
		t.Fatal("same original key lost rotation debit correlation", err)
	}
	if _, err := limiter.Admit(t.Context(), safeFacts(t, "198.51.100.2"), r); err != nil || backend.last.CommandID != rotation.CommandID || backend.last.Requests[0].Key == rotation.Requests[0].Key {
		t.Fatal("changed IP minted a new rotation command instead of preserving original intent", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("synthetic-next-rotation"))
	if err != nil {
		t.Fatal(err)
	}
	r.IdempotencyKey = key
	if _, err := limiter.Admit(t.Context(), facts, r); err != nil || backend.last.CommandID == rotation.CommandID || backend.last.Requests[1].Key != rotation.Requests[1].Key {
		t.Fatal("new rotation key failed to retain shared subject quota", err)
	}
	before := backend.calls
	for _, operation := range []string{"identity.scim.connection-rotate", "identity.mfa.recovery-regenerate", "identity.privacy-export.download-capability-issue", "identity.session.refresh"} {
		r.OperationID = operation
		if _, err := limiter.Admit(t.Context(), facts, r); !errors.Is(err, identityhttp.ErrInvalidInput) || backend.calls != before {
			t.Fatal("rotation exception broadened other rotations", operation, err)
		}
	}
}

func TestOAuthClientRotateSecretRateDenialAndUnknownFailClosed(t *testing.T) {
	limiter, backend := secretLimiter(t)
	r := secretRequest(t)
	r.OperationID = "identity.oauth-server.client-rotate-secret"
	facts := safeFacts(t, "198.51.100.1")
	backend.mode = 1
	if out, err := limiter.Admit(t.Context(), facts, r); !errors.Is(err, identityhttp.ErrRateLimited) || out.Allowed {
		t.Fatal("rotation did not retain shared quota denial", err)
	}
	backend.mode = 2
	if out, err := limiter.Admit(t.Context(), facts, r); !errors.Is(err, identityhttp.ErrRateUnavailable) || out.Allowed {
		t.Fatal("unknown debit admitted rotation", err)
	}
}
