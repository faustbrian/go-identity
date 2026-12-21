package mfapostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestPhoneOTPContinuationHistoryRetainsOriginalWithoutRenewal(t *testing.T) {
	c, primary, challenge := phoneOTPContinuationFixture(t)
	s, _ := c.Bindings()
	wire, err := encodeContinuationScope(c)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	for _, mode := range []string{"original", "absent", "wrong-child", "wrong-user", "wrong-browser", "wrong-scope", "wrong-primary", "unrelated-origin", "uncommitted-lineage", "corrupt-scope", "wrong-time", "storage-unavailable"} {
		t.Run(mode, func(t *testing.T) {
			binding, plan := primary, challenge
			if mode == "wrong-primary" {
				binding.Plan.AttemptFingerprint[0] ^= 1
			}
			if mode == "unrelated-origin" {
				binding.Command.OperationID = "identity.password.signin"
			}
			calls := 0
			query := func(_ context.Context, _ string, _ []any, dst ...any) error {
				calls++
				if mode == "absent" {
					return pgx.ErrNoRows
				}
				if mode == "storage-unavailable" {
					return errors.New("test storage unavailable")
				}
				*dst[0].(*string), *dst[1].(*string), *dst[2].(*string) = string(s.ID), string(s.SubjectID), string(s.SourcePreAuthID)
				*dst[3].(*[]byte), *dst[4].(*[]byte) = append([]byte(nil), plan.ScopeDigest[:]...), append([]byte(nil), wire...)
				*dst[5].(*uint32), *dst[6].(*time.Time), *dst[7].(*time.Time), *dst[8].(*bool) = s.MaxAttempts, s.IssuedAt, s.ExpiresAt, true
				switch mode {
				case "wrong-child":
					*dst[0].(*string) = "AgICAgICAgICAgICAgICAg"
				case "wrong-user":
					*dst[1].(*string) = "other"
				case "wrong-browser":
					*dst[2].(*string) = "AgICAgICAgICAgICAgICAg"
				case "wrong-scope":
					(*dst[3].(*[]byte))[0] ^= 1
				case "uncommitted-lineage":
					*dst[8].(*bool) = false
				case "corrupt-scope":
					*dst[4].(*[]byte) = []byte("{}")
				case "wrong-time":
					*dst[7].(*time.Time) = s.ExpiresAt.Add(time.Second)
				}
				return nil
			}
			got, found, err := readPhoneOTPContinuation(t.Context(), query, binding, plan, true)
			if mode == "original" {
				digest, _ := got.ScopeDigest()
				if err != nil || !found || digest != plan.ScopeDigest {
					t.Fatal("original historical scope denied or renewed", err)
				}
			} else if mode == "absent" {
				if err != nil || found || !reflect.DeepEqual(got, mfa.PartialAuthContinuation{}) {
					t.Fatal("absent evidence fabricated a continuation", err)
				}
			} else if err == nil || !reflect.DeepEqual(got, mfa.PartialAuthContinuation{}) {
				t.Fatal("foreign/corrupt historical scope returned metadata")
			}
			if mode == "unrelated-origin" && calls != 0 {
				t.Fatal("alternate origin reached phone continuation storage")
			}
		})
	}
}

func TestPhoneOTPContinuationRecoveryNeedsExactWork(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		if status, err := RecoverPhoneOTPContinuation(ctx, kernel.RecoveryWork{}, nil); err == nil || status != kernel.RecoveryUnknown {
			t.Fatal("unowned Work classified a phone continuation")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if status, err := RecoverPhoneOTPContinuation(ctx, kernel.RecoveryWork{}, nil); !errors.Is(err, context.Canceled) || status != kernel.RecoveryUnknown {
		t.Fatal("cancellation fabricated recovery evidence", err)
	}
}
