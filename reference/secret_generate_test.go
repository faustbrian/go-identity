package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferenceSecretGenerateClosedProfiles(t *testing.T) {
	for _, profile := range []struct {
		name   string
		length int
		decode func(string) ([]byte, error)
	}{
		{"base64url-256", 43, base64.RawURLEncoding.Strict().DecodeString},
		{"hex-256", 64, hex.DecodeString},
	} {
		t.Run(profile.name, func(t *testing.T) {
			selected, err := reference.NewSecretProfile(profile.name)
			if err != nil {
				t.Fatal(err)
			}
			result, err := reference.ReferenceSecretGenerate(context.Background(), reference.ReferenceSecretGenerateRequest{Profile: selected})
			if err != nil {
				t.Fatal(err)
			}
			if result.Metadata.Profile() != profile.name || result.Metadata.Length() != profile.length || result.Metadata.EntropyBits() != 256 {
				t.Fatal("generated metadata does not match the selected profile")
			}
			if len(result.Metadata.Profile()) > 256 || result.Metadata.Length() > 8192 {
				t.Fatal("generated result exceeds retained bounds")
			}
			var borrowed []byte
			err = result.Secret.Reveal(context.Background(), func(_ context.Context, secret []byte) error {
				borrowed = secret
				if len(secret) != profile.length || cap(secret) != len(secret) {
					t.Fatal("secret length or borrow capacity differs from the profile")
				}
				raw, err := profile.decode(string(secret))
				defer clear(raw)
				if err != nil || len(raw) != 32 {
					t.Fatal("secret is not the canonical 32-byte encoding")
				}
				if profile.name == "hex-256" && strings.ToLower(string(secret)) != string(secret) {
					t.Fatal("hexadecimal output is not lowercase")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			assertGeneratedSecretCleared(t, borrowed)
			if result.Metadata.Profile() != profile.name || result.Metadata.Length() != profile.length || result.Metadata.EntropyBits() != 256 {
				t.Fatal("revealing a secret changed its safe metadata")
			}
		})
	}
}

func TestReferenceSecretGenerateRejectsUnknownProfilesAndInvalidInput(t *testing.T) {
	for _, name := range []string{"", "base64", "hex", "base64url-128", "BASE64URL-256", "base64url-256 ", strings.Repeat("x", 257)} {
		_, err := reference.NewSecretProfile(name)
		assertGeneratedSecretInvalidInput(t, err)
		if strings.Contains(fmt.Sprintf("%+v", err), name) && len(name) > 16 {
			t.Fatal("invalid profile leaked into diagnostics")
		}
	}
	_, err := reference.ReferenceSecretGenerate(context.Background(), reference.ReferenceSecretGenerateRequest{})
	assertGeneratedSecretInvalidInput(t, err)
	profile, err := reference.NewSecretProfile("base64url-256")
	if err != nil {
		t.Fatal(err)
	}
	_, err = reference.ReferenceSecretGenerate(nil, reference.ReferenceSecretGenerateRequest{Profile: profile})
	assertGeneratedSecretInvalidInput(t, err)
	var zero reference.RevealOnceSecret
	assertGeneratedSecretInvalidInput(t, zero.Reveal(context.Background(), func(context.Context, []byte) error {
		t.Fatal("zero secret invoked borrower")
		return nil
	}))
}

func TestReferenceSecretGenerateHonorsCancellation(t *testing.T) {
	profile, err := reference.NewSecretProfile("hex-256")
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = reference.ReferenceSecretGenerate(cancelled, reference.ReferenceSecretGenerateRequest{Profile: profile})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled generation did not return cancellation")
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	_, err = reference.ReferenceSecretGenerate(expired, reference.ReferenceSecretGenerateRequest{Profile: profile})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired generation did not return deadline exceeded")
	}
	result := generateReferenceSecret(t)
	for _, ctx := range []context.Context{cancelled, expired} {
		err := result.Secret.Reveal(ctx, func(context.Context, []byte) error {
			t.Fatal("cancelled reveal invoked borrower")
			return nil
		})
		if !errors.Is(err, ctx.Err()) {
			t.Fatal("reveal did not preserve context classification")
		}
	}
	assertGeneratedSecretInvalidInput(t, result.Secret.Reveal(nil, func(context.Context, []byte) error { return nil }))
	assertGeneratedSecretInvalidInput(t, result.Secret.Reveal(context.Background(), nil))
	if err := result.Secret.Reveal(context.Background(), func(context.Context, []byte) error { return nil }); err != nil {
		t.Fatal("rejected pre-admission calls consumed the secret")
	}
}

func TestReferenceSecretGenerateAliasesHaveOneConcurrentReveal(t *testing.T) {
	result := generateReferenceSecret(t)
	var winners atomic.Int32
	var failures atomic.Int32
	var workers sync.WaitGroup
	for range 32 {
		alias := result.Secret
		workers.Go(func() {
			err := alias.Reveal(context.Background(), func(context.Context, []byte) error {
				winners.Add(1)
				return nil
			})
			if err != nil {
				var conflict identity.ConflictError
				if !errors.As(err, &conflict) {
					failures.Add(1)
				}
			}
		})
	}
	workers.Wait()
	if winners.Load() != 1 || failures.Load() != 0 {
		t.Fatal("copies did not enforce exactly one atomic reveal")
	}
}

func TestReferenceSecretGenerateCallsOwnIndependentFreshMaterial(t *testing.T) {
	first := generateReferenceSecret(t)
	second := generateReferenceSecret(t)
	err := first.Secret.Reveal(context.Background(), func(_ context.Context, left []byte) error {
		return second.Secret.Reveal(context.Background(), func(_ context.Context, right []byte) error {
			if bytes.Equal(left, right) {
				t.Fatal("independent generations reused secret material")
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestReferenceSecretGenerateFailedBorrowIsClearedAndTerminal(t *testing.T) {
	for _, failure := range []string{"error", "panic", "cancel", "reentrant"} {
		t.Run(failure, func(t *testing.T) {
			result := generateReferenceSecret(t)
			alias := result.Secret
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var borrowed []byte
			err := result.Secret.Reveal(ctx, func(received context.Context, value []byte) error {
				if received != ctx {
					t.Fatal("borrower did not receive caller context")
				}
				borrowed = value
				switch failure {
				case "error":
					return errors.New(string(value))
				case "panic":
					panic(string(value))
				case "cancel":
					cancel()
					return nil
				case "reentrant":
					return alias.Reveal(ctx, func(context.Context, []byte) error {
						t.Fatal("reentrant reveal invoked borrower")
						return nil
					})
				}
				return nil
			})
			if err == nil {
				t.Fatal("failed callback became a successful reveal")
			}
			if failure == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("callback cancellation lost context classification")
			}
			if failure == "error" || failure == "panic" {
				var unavailable identity.UnavailableError
				if !errors.As(err, &unavailable) {
					t.Fatal("callback error or panic escaped the redacted unavailable boundary")
				}
			}
			assertGeneratedSecretCleared(t, borrowed)
			var conflict identity.ConflictError
			err = alias.Reveal(context.Background(), func(context.Context, []byte) error {
				t.Fatal("failed callback rearmed the secret")
				return nil
			})
			if !errors.As(err, &conflict) {
				t.Fatal("consumed secret did not report conflict")
			}
		})
	}
}

func TestReferenceSecretGenerateDestroyIsTerminalAcrossCopies(t *testing.T) {
	result := generateReferenceSecret(t)
	alias := result.Secret
	result.Secret.Destroy()
	alias.Destroy()
	var conflict identity.ConflictError
	err := alias.Reveal(context.Background(), func(context.Context, []byte) error {
		t.Fatal("destroyed secret invoked borrower")
		return nil
	})
	if !errors.As(err, &conflict) {
		t.Fatal("destroyed secret did not report conflict")
	}
	var zero reference.RevealOnceSecret
	zero.Destroy()
}

func TestReferenceSecretGenerateDestroyDoesNotRaceAdmittedBorrow(t *testing.T) {
	result := generateReferenceSecret(t)
	var borrowed []byte
	err := result.Secret.Reveal(context.Background(), func(_ context.Context, value []byte) error {
		borrowed = value
		var destroyer sync.WaitGroup
		destroyer.Go(result.Secret.Destroy)
		destroyer.Wait()
		if bytes.Equal(value, make([]byte, len(value))) {
			t.Fatal("Destroy cleared an active borrow instead of unclaimed material")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertGeneratedSecretCleared(t, borrowed)
}

func TestReferenceSecretGenerateCancellationCauseDoesNotDisclose(t *testing.T) {
	result := generateReferenceSecret(t)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var borrowed []byte
	err := result.Secret.Reveal(ctx, func(_ context.Context, value []byte) error {
		borrowed = value
		cancel(errors.New(string(value)))
		return nil
	})
	if !errors.Is(err, context.Canceled) || err.Error() != "identity: cancelled" {
		t.Fatal("cancellation cause crossed the redacted error boundary")
	}
	assertGeneratedSecretCleared(t, borrowed)
}

func TestReferenceSecretGenerateWholeObjectsAndFailuresRedact(t *testing.T) {
	result := generateReferenceSecret(t)
	profile, err := reference.NewSecretProfile("base64url-256")
	if err != nil {
		t.Fatal(err)
	}
	err = result.Secret.Reveal(context.Background(), func(_ context.Context, value []byte) error {
		secret := string(value)
		objects := []any{result, result.Secret, result.Metadata, profile, reference.ReferenceSecretGenerateRequest{Profile: profile}}
		for _, object := range objects {
			assertGeneratedSecretRedacted(t, object, secret)
			if encoded, err := json.Marshal(object); err == nil || bytes.Contains(encoded, value) {
				t.Fatal("secret-bearing object allowed JSON serialization")
			}
			text, ok := object.(interface{ MarshalText() ([]byte, error) })
			if !ok {
				t.Fatal("secret-bearing object lacks text disclosure refusal")
			}
			if encoded, err := text.MarshalText(); err == nil || bytes.Contains(encoded, value) {
				t.Fatal("secret-bearing object allowed text serialization")
			}
		}
		return fmt.Errorf("borrowed secret: %s", value)
	})
	if err == nil {
		t.Fatal("callback failure became success")
	}
	// Even unwrapping must not return a caller error that contains the secret.
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if cause.Error() != "identity: unavailable" {
			t.Fatal("callback error escaped the redacted failure boundary")
		}
	}
}

func generateReferenceSecret(t *testing.T) reference.ReferenceSecretGenerateResult {
	t.Helper()
	profile, err := reference.NewSecretProfile("base64url-256")
	if err != nil {
		t.Fatal(err)
	}
	result, err := reference.ReferenceSecretGenerate(context.Background(), reference.ReferenceSecretGenerateRequest{Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(result.Secret.Destroy)
	return result
}

func assertGeneratedSecretCleared(t *testing.T, value []byte) {
	t.Helper()
	if len(value) == 0 {
		t.Fatal("borrower was not exercised")
	}
	for _, octet := range value {
		if octet != 0 {
			t.Fatal("borrowed bytes were not cleared")
		}
	}
}

func assertGeneratedSecretInvalidInput(t *testing.T, err error) {
	t.Helper()
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) {
		t.Fatal("invalid input did not return the retained input classification")
	}
}

func assertGeneratedSecretRedacted(t *testing.T, value any, secret string) {
	t.Helper()
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X"} {
		if strings.Contains(fmt.Sprintf(format, value), secret) {
			t.Fatal("diagnostic formatting disclosed secret bytes")
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("generated", "value", value)
	if strings.Contains(logs.String(), secret) {
		t.Fatal("structured logging disclosed secret bytes")
	}
}
