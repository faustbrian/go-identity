//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestConsumeSSORecoveryPreAuthPostgres(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	c := Config{Schema: "session_store", MaximumDuration: time.Second}
	history, err := (PreAuthMigrationSource{Schema: c.Schema, Version: 25}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install existing original pre-auth table", err)
		}
	}
	begin := func(t *testing.T) preAuthTestTx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			_ = tx.Rollback(cleanup)
		})
		return preAuthTestTx{tx}
	}
	seed := func(t *testing.T, at time.Time) (session.PreAuthTransaction, PreAuthUse, session.Token, session.DigestKey) {
		t.Helper()
		original, use, cookie, key := ssoRecoveryConsumeFixture(t, at)
		bound, _ := original.SSORecoveryBindings()
		id, err := identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		bound.Transaction.Binding.ID = id
		bound.Transaction.Cookie, err = cookie.SSORecoveryPreAuthDigest(key, bound.Transaction.Binding, bound.Scope)
		if err != nil {
			t.Fatal(err)
		}
		original, err = session.NewSSORecoveryPreAuthTransaction(bound)
		if err != nil {
			t.Fatal(err)
		}
		q := begin(t)
		if err := insertPreAuthProfile(ctx, q, c, original, session.PreAuthProviderBinding{}, true); err != nil {
			t.Fatal(err)
		}
		if err := q.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return original, use, cookie, key
	}
	state := func(t *testing.T, original session.PreAuthTransaction, want string, version string) {
		t.Helper()
		b, _ := original.SSORecoveryBindings()
		var current, revision string
		if err := pool.Raw().QueryRow(ctx, `SELECT state,version::text FROM session_store.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`, string(b.Transaction.Binding.Intent.TenantID), string(b.Transaction.Binding.ID)).Scan(&current, &revision); err != nil || current != want || revision != version {
			t.Fatal("original recovery browser state changed unexpectedly", err)
		}
	}
	for _, mode := range []string{"wrong scope", "wrong cookie", "wrong origin", "expired", "success and replay", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Now().UTC()
			if mode == "expired" {
				at = at.Add(-5 * time.Minute)
			}
			original, use, cookie, key := seed(t, at)
			bound, _ := original.SSORecoveryBindings()
			expected, origin := bound.Scope, bound.Transaction.Binding.Intent.Origin
			if mode == "wrong scope" {
				expected.PolicyVersion++
			}
			if mode == "wrong cookie" {
				cookie, err = session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "wrong origin" {
				origin += "/"
			}
			q := begin(t)
			err := ConsumeSSORecoveryPreAuth(ctx, q, c, original, use, expected, origin, cookie, key)
			if mode == "success and replay" || mode == "rollback" {
				if err != nil {
					t.Fatal("actual original recovery browser could not be consumed", err)
				}
			} else if err == nil {
				t.Fatal("foreign or expired recovery browser was consumed")
			}
			if mode != "success and replay" {
				if err := q.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				state(t, original, "issued", "1")
				if mode != "rollback" {
					return
				}
				q = begin(t)
				if err := ConsumeSSORecoveryPreAuth(ctx, q, c, original, use, expected, origin, cookie, key); err != nil {
					t.Fatal("rollback stranded original browser custody", err)
				}
			}
			if err := q.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			state(t, original, "consumed", "3")
			q = begin(t)
			var forbidden identity.ForbiddenError
			if err := ConsumeSSORecoveryPreAuth(ctx, q, c, original, use, expected, origin, cookie, key); !errors.As(err, &forbidden) {
				t.Fatal("terminal original browser replay reacquired consumption", err)
			}
			if err := q.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadPreAuth(ctx, pool.Raw(), c, bound.Transaction.Binding.Intent.TenantID, bound.Transaction.Binding.ID); !errors.As(err, &forbidden) {
				t.Fatal("consumed recovery profile acquired ordinary browser projection", err)
			}
			loaded, err := ReadSSORecoveryPreAuth(ctx, pool.Raw(), c, bound.Transaction.Binding.Intent.TenantID, bound.Transaction.Binding.ID)
			retained, bindErr := loaded.SSORecoveryBindings()
			if err != nil || bindErr != nil || retained != bound {
				t.Fatal("consumption rewrote original scope, HMAC or timeline", err, bindErr)
			}
		})
	}
}
