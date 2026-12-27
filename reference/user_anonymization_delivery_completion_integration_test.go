//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

const referenceDeliveryCompletionKeyVersion = 43

// Once every attributable payload is erased, the delivery consumer records its
// acknowledgement and the owner applies it.
func TestReferencePostgresUserAnonymizationDeliveryCompletion(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeExpiredDelivery: true, anonymizeDeliveryCompletion: true,
	}, true)
}

// configureReferenceDeliveryCompletion selects the completion beside every
// eraser the composed flows need.
func configureReferenceDeliveryCompletion(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	q := c.UserAnonymization.QueuedDelivery
	if q == nil || !q.EnableExpiredUncertain {
		t.Fatal("the delivery completion needs the queued cleaner with expired erasure")
	}
	q.EnableSignup = c.PasswordSignup != nil
	q.EnableEmailReset = c.PasswordReset != nil && c.PasswordReset.Native.Request != nil
	q.EnableMagicLink = c.MagicLink != nil
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceDeliveryCompletionKeyVersion, [32]byte{0x43})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.DeliveryCompletion = &reference.UserAnonymizationDeliveryCompletionConfig{
		CurrentKeyVersion: referenceDeliveryCompletionKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceDeliveryCompletionKeyVersion: key},
	}
}

// proveReferenceDeliveryCompletion drives every selected eraser for the
// released target until the completion records the applied acknowledgement,
// then applies it to the owner; replays return the originals.
func proveReferenceDeliveryCompletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, c reference.StoreConfiguration, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal("initialized Reference delivery worker", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeDeliveryApplicationAbsent) || got != (kernel.AppliedUserAnonymizeDelivery{}) {
		t.Fatal("an owner application was recorded before the acknowledgement", err)
	}
	q := c.UserAnonymization.QueuedDelivery
	// The target's own signup message is still with its provider: settle it
	// with an authentic delivered receipt, as the provider would, so the
	// delivery confirms and erases it. Without a receipt it would hold the
	// completion until its link expires.
	if receipt := f.deliveryCompletionReceipt; receipt != nil {
		rows, err := f.pool.Raw().Query(ctx, `SELECT d.effect_id FROM identity.registration_bindings r
 JOIN identity.delivery_intents d ON d.tenant_id=r.tenant_id AND d.command_purpose=r.purpose AND d.command_id=r.command_id
 WHERE r.tenant_id=$1 AND r.user_id=$2 AND r.purpose='identity.password.signup' AND d.effect_index=0 AND d.state='submitted' AND d.ciphertext IS NOT NULL`, string(scope.TenantID), string(scope.UserID))
		if err != nil {
			t.Fatal(err)
		}
		intents, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		for _, intent := range intents {
			receipt.settle(t, ctx, f, features, intent)
		}
	}
	// Submitted and outcome-unknown payloads are erasable only once due, so
	// wait for the latest attributable deadline instead of racing it.
	var latest *time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(expires_at) FROM identity.delivery_intents WHERE tenant_id=$1 AND identity.delivery_binding_user(binding_aad) COLLATE "C"=$2::identity.directory_id AND ciphertext IS NOT NULL AND state IN ('submitted','outcome-unknown')`,
		string(scope.TenantID), string(scope.UserID)).Scan(&latest); err != nil {
		t.Fatal("read the latest attributable delivery deadline", err)
	}
	if latest != nil {
		time.Sleep(time.Until(*latest) + 50*time.Millisecond)
	}
	var completed deliverypg.UserAnonymizeDeliveryCompletionResult
	for range 8 {
		if _, err := worker.EraseQueued(ctx, scope, 16); err != nil {
			t.Fatal("erase queued payloads", err)
		}
		if _, err := worker.EraseExpiredUncertain(ctx, scope, 16); err != nil {
			t.Fatal("erase due payloads", err)
		}
		if q.EnableSignup {
			if _, err := worker.EraseQueuedSignup(ctx, scope); err != nil {
				t.Fatal("erase the queued signup message", err)
			}
			if _, err := worker.EraseExpiredUncertainSignup(ctx, scope); err != nil {
				t.Fatal("erase the due signup message", err)
			}
		}
		if q.EnableEmailReset {
			for _, erase := range []func(context.Context, kernel.UserAnonymizeCascadeScope, identity.CommandID, int) (deliverypg.UserAnonymizeResetPayloadResult, error){worker.EraseQueuedEmailReset, worker.EraseExpiredUncertainEmailReset} {
				var after identity.CommandID
				for {
					page, err := erase(ctx, scope, after, 16)
					if err != nil {
						t.Fatal("erase reset messages", err)
					}
					if !page.More {
						break
					}
					after = page.NextAfter
				}
			}
		}
		if q.EnableMagicLink {
			var after identity.CommandID
			for {
				page, err := worker.EraseQueuedMagicLink(ctx, scope, after, 16)
				if err != nil {
					t.Fatal("erase queued magic-link messages", err)
				}
				if !page.More {
					break
				}
				after = page.NextAfter
			}
			after = ""
			for {
				page, err := worker.EraseExpiredUncertainMagicLink(ctx, scope, after, 16)
				if err != nil {
					t.Fatal("erase due magic-link messages", err)
				}
				if !page.More {
					break
				}
				after = page.NextAfter
			}
		}
		completed, err = worker.Complete(ctx, scope)
		if err != nil {
			t.Fatal("delivery completion", err)
		}
		if completed.State != deliverypg.UserAnonymizeDeliveryCompletionPending {
			break
		}
	}
	record := completed.Acknowledgement.Record()
	if completed.State != deliverypg.UserAnonymizeDeliveryCompletionApplied || record.ConsumerID != "identity/delivery" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.EvidenceKeyVersion != referenceDeliveryCompletionKeyVersion {
		// Name every payload still holding ciphertext, so a pending result
		// points at the eraser or deadline it waits for.
		rows, err := f.pool.Raw().Query(ctx, `SELECT deployment::text,state,command_purpose,effect_index::text,expires_at>clock_timestamp(),COALESCE(identity.delivery_binding_user(binding_aad)::text,'-') FROM identity.delivery_intents WHERE tenant_id=$1 AND ciphertext IS NOT NULL ORDER BY created_at`, string(scope.TenantID))
		if err != nil {
			t.Log("remaining payload query", err)
		} else {
			for rows.Next() {
				var deployment, state, purpose, index, user string
				var future bool
				if err := rows.Scan(&deployment, &state, &purpose, &index, &future, &user); err != nil {
					t.Log("remaining payload scan", err)
					continue
				}
				t.Logf("remaining payload: deployment=%s state=%s purpose=%s effect=%s not_yet_due=%t target=%t", deployment, state, purpose, index, future, user == string(scope.UserID))
			}
			if err := rows.Err(); err != nil {
				t.Log("remaining payload rows", err)
			}
			rows.Close()
		}
		t.Fatal("the released target's delivery consumer did not complete", completed.State, completed.Held)
	}
	var remaining int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND identity.delivery_binding_user(binding_aad) COLLATE "C"=$2::identity.directory_id AND ciphertext IS NOT NULL`,
		string(scope.TenantID), string(scope.UserID)).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatal("the completion was recorded while the account still held payload ciphertext", err, remaining)
	}
	if again, err := worker.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated completion did not return the original acknowledgement", err)
	}
	if status, err := worker.CompletionStatus(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("completion status did not return the original acknowledgement", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact delivery acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	t.Logf("identity/delivery completed cascade %s and applied it to the owner", scope.CascadeID)
}
