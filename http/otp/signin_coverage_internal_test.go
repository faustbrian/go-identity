package otphttp

import (
	"errors"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSigninCoverageInternalFallbacks(t *testing.T) {
	if a := signinAttemptFor(nil); a == nil || a.out != (SigninResponse{CommitOutcome: "none"}) || a.attempted {
		t.Fatal("a request without attempt custody claimed one")
	}
	if a := signinAttemptFor(httptest.NewRequestWithContext(t.Context(), "POST", "/", nil)); a.out != (SigninResponse{CommitOutcome: "none"}) {
		t.Fatal("a request outside the pipeline claimed an attempt")
	}
	if got := (signinFailure{status: 403, code: "denied"}).Error(); got != "identity.http.otp.signin.denied" {
		t.Fatal("signin failure text changed", got)
	}
	if got := signinPublicError("rate_limited").Error(); got != "rate_limited" {
		t.Fatal("public signin error text changed", got)
	}
	var nilPipeline *signinPipeline
	for _, p := range []*signinPipeline{nilPipeline, {}} {
		if h, err := p.WithOperationMiddleware(nil); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("an empty signin pipeline bound middleware", err)
		}
	}
}
