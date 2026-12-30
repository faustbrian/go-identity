package sessionhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// A confirmation without its cookie-clearing attempt is refused before the
// irreversible owner runs; with one, the owner is reached.
func TestDeletionConfirmRefusesWithoutItsAttempt(t *testing.T) {
	calls := 0
	c := DeletionConfig{Confirm: func(context.Context, DeletionConfirmInput, DeletionConfirmAdmit) (DeletionConfirmOutcome, error) {
		calls++
		return DeletionConfirmOutcome{}, identity.ForbiddenError{}
	}}
	w := httptest.NewRecorder()
	handleDeletionConfirm(w, context.Background(), c, deletionConfirmIngress{})
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != `{"error":"unavailable"}`+"\n" || calls != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, calls, w.Body.String())
	}
	attempt := &deletionAttempt{}
	handleDeletionConfirm(httptest.NewRecorder(), context.WithValue(context.Background(), deletionAttemptKey{}, attempt), c, deletionConfirmIngress{})
	if calls != 1 || attempt.clear {
		t.Fatalf("calls=%d clear=%v", calls, attempt.clear)
	}
}

func TestDeletionCredentialsRefuseAMissingRequestOrURL(t *testing.T) {
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, deletionConfirmPath, nil)
	r.URL = nil
	for name, r := range map[string]*http.Request{"nil request": nil, "nil URL": r} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, err := decodeDeletionCredentials(r, deletionConfirmPath, "https://tenant.example", "__Host-identity_session", nil, nil, nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}
