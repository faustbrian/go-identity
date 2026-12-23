//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The identity/oauth/onetap consumer acknowledges an original compromise and
// an original global logout once each, by the proof-only closure; each lock
// refuses the other cascade kind, foreign selections never admit, and other
// consumers are untouched.
func TestOneTapGlobalConsumerAcknowledgesCompromiseAndLogoutOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason identity.GlobalAuthorityAdvanceReason
	}{
		{name: "compromise", reason: identity.GlobalAuthorityCompromise},
		{name: "logout", reason: identity.GlobalAuthorityLogout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, pool, riskScope, _, contracts := riskGlobalCascade(t, tc.reason)
			h, err := (OneTapGlobalConsumerMigrationSource{Version: 19}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range h {
				if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
					t.Fatal("install the One Tap consumer shape", err)
				}
			}
			scope, contract := OneTapGlobalConsumerScope(riskScope), contracts["identity/oauth/onetap"]
			lock, acknowledge := LockOneTapGlobalConsumer, AcknowledgeOneTapGlobalConsumer
			otherAcknowledge := AcknowledgeOneTapGlobalLogoutConsumer
			if tc.reason == identity.GlobalAuthorityLogout {
				lock, acknowledge, otherAcknowledge = LockOneTapGlobalLogoutConsumer, AcknowledgeOneTapGlobalLogoutConsumer, AcknowledgeOneTapGlobalConsumer
			}
			state := func() (string, *time.Time) {
				t.Helper()
				var s string
				var at *time.Time
				if err := pool.Raw().QueryRow(ctx, `SELECT state,acknowledged_at FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/oauth/onetap'`, string(scope.CascadeID)).Scan(&s, &at); err != nil {
					t.Fatal(err)
				}
				return s, at
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if admission, err := lock(ctx, tx, scope, contract); err != nil || admission.BeforeVersion != 1 || admission.AfterVersion != 2 || !admission.AcknowledgedAt.IsZero() {
				t.Fatal("the original cascade did not admit the One Tap consumer", err)
			}
			_ = tx.Rollback(ctx)

			foreign, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			var forbidden identity.ForbiddenError
			for name, attempt := range map[string]func() (OneTapGlobalConsumerAdmission, error){
				"risk contract": func() (OneTapGlobalConsumerAdmission, error) {
					tx, _ := pool.Raw().Begin(ctx)
					defer tx.Rollback(ctx)
					return acknowledge(ctx, tx, scope, contracts["identity/risk"])
				},
				"foreign command": func() (OneTapGlobalConsumerAdmission, error) {
					s := scope
					s.SourceCommandID = foreign
					tx, _ := pool.Raw().Begin(ctx)
					defer tx.Rollback(ctx)
					return acknowledge(ctx, tx, s, contract)
				},
				"other cascade kind": func() (OneTapGlobalConsumerAdmission, error) {
					tx, _ := pool.Raw().Begin(ctx)
					defer tx.Rollback(ctx)
					return otherAcknowledge(ctx, tx, scope, contract)
				},
			} {
				if _, err := attempt(); !errors.As(err, &forbidden) {
					t.Fatal("a foreign selection acknowledged the One Tap consumer", name, err)
				}
			}
			if s, at := state(); s != "pending" || at != nil {
				t.Fatal("refused acknowledgements changed the consumer", s)
			}

			tx, err = pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			acked, err := acknowledge(ctx, tx, scope, contract)
			if err != nil || acked.AcknowledgedAt.IsZero() {
				t.Fatal("the One Tap acknowledgement failed", err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if s, at := state(); s != "applied" || at == nil || !at.UTC().Equal(acked.AcknowledgedAt) {
				t.Fatal("the acknowledgement is not durable", s)
			}
			tx, err = pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			replay, err := acknowledge(ctx, tx, scope, contract)
			if err != nil || !replay.AcknowledgedAt.Equal(acked.AcknowledgedAt) {
				t.Fatal("the replay changed the original acknowledgement", err)
			}
			_ = tx.Commit(ctx)
			var risk, proxy string
			if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/risk'),
 (SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/oauth/proxy')`, string(scope.CascadeID)).Scan(&risk, &proxy); err != nil || risk != "pending" || proxy != "pending" {
				t.Fatal("the One Tap acknowledgement changed another consumer", risk, proxy, err)
			}
			if tc.reason == identity.GlobalAuthorityCompromise {
				// The risk consumer still acknowledges live under v3.
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if a, err := AcknowledgeRiskGlobalConsumer(ctx, tx, riskScope, contracts["identity/risk"]); err != nil || a.AcknowledgedAt.IsZero() {
					t.Fatal("the risk acknowledgement failed under the v3 shape", err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/risk'`, string(scope.CascadeID)).Scan(&risk); err != nil || risk != "applied" {
					t.Fatal("the risk acknowledgement is not durable under the v3 shape", risk, err)
				}
			}
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authority_consumers SET acknowledged_at=NULL WHERE cascade_id=$1 AND consumer_id='identity/oauth/onetap'`, string(scope.CascadeID)); err == nil {
				t.Fatal("an applied One Tap consumer without its acknowledgement time was accepted")
			}
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authority_consumers SET state='applied',acknowledged_at=clock_timestamp() WHERE cascade_id=$1 AND consumer_id='identity/session'`, string(scope.CascadeID)); err == nil {
				t.Fatal("an unsupported consumer was applied")
			}
		})
	}
}

// The One Tap shape replaces the risk shape by name: installing it where the
// risk shape is absent fails instead of silently widening another shape.
func TestOneTapGlobalConsumerMigrationRequiresTheRiskShape(t *testing.T) {
	ctx, pool, _, _, _ := riskGlobalCascade(t, identity.GlobalAuthorityCompromise)
	h, err := (OneTapGlobalConsumerMigrationSource{Version: 19}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `ALTER TABLE identity.global_authority_consumers DROP CONSTRAINT global_consumer_ack_shape_v2`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, h[0].UpSQL()); err == nil {
		t.Fatal("the One Tap shape installed without the risk shape")
	}
}
