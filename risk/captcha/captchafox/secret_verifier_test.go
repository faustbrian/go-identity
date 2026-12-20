package captchafox_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/captcha"
)

func TestCaptchaFoxSecretVerifierUsesActualCopiedOwnerAndSite(t *testing.T) {
	var calls atomic.Int32
	cfg := config()
	p := client(t, cfg, func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.ParseForm() != nil || len(r.PostForm) != 3 || r.PostForm.Get("secret") != "synthetic-provider-secret" || r.PostForm.Get("sitekey") != cfg.Profile.SiteKey || r.PostForm.Has("idempotency_key") || r.PostForm.Has("action") {
			t.Error("actual owner/site/no-idempotency profile changed")
		}
		return response(r, validBody), nil
	})
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.SecretVerifier(key); err != nil || calls.Load() != 0 {
		t.Fatal("actual immutable CaptchaFox owner binding", err)
	}
	for i := range cfg.Secret {
		cfg.Secret[i] = 'x'
	}
	if result, err := p.Verify(context.Background(), input(t)); err != nil || result.Evidence.Action.Available || result.Evidence.ScoreAvailable {
		t.Fatal("copied provider invented action/score", err)
	}
	wrong := client(t, config(), func(r *http.Request) (*http.Response, error) {
		return response(r, strings.Replace(validBody, "example.com", "other.example.com", 1)), nil
	})
	if _, err := wrong.SecretVerifier(key); err != nil {
		t.Fatal(err)
	}
	if result, err := wrong.Verify(context.Background(), input(t)); err == nil || result.Outcome == captcha.OutcomeSolved {
		t.Fatal("foreign hostname accepted by bound actual Client", err)
	}
}

func TestCaptchaFoxSecretVerifierConcurrentCloseRejectsFreshCustodyWithoutIO(t *testing.T) {
	p := client(t, config(), func(r *http.Request) (*http.Response, error) {
		t.Error("credential binding performed provider IO")
		return response(r, validBody), nil
	})
	key, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 8)
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			<-start
			_, err := p.SecretVerifier(key)
			results <- err
		})
	}
	close(start)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := p.Close(ctx); err != nil {
		t.Fatal(err)
	}
	readers.Wait()
	close(results)
	for err := range results {
		if err != nil && !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("unexpected concurrent owner-binding outcome", err)
		}
	}
	if _, err := p.SecretVerifier(key); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("closed owner acquired fresh credential custody", err)
	}
}
