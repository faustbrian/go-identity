//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Storage-only coverage. The native OTP owner separately proves actual
// pre-auth/cookie authentication, challenge suppression and retained response.
func TestPhoneSignupNeutralEffectsPostgres(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, identifierRetirementSQL); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"occupied", "retired", "late-conflict"} {
		t.Run(mode, func(t *testing.T) {
			w, owner, command, intent, _ := phoneSignupAvailabilityFixture(t, "apply")
			spec, _ := command.Feature()
			spec.Binding.TenantID = identity.TenantID("neutral-phone-" + mode)
			intent.TenantID = spec.Binding.TenantID
			command = phoneSignupAvailabilityCommand(t, spec)
			w.state.binding, w.state.featureApplyCommand = spec.Binding, &command
			plan := w.state.execution.reservation.plan
			plan.binding, plan.phoneSignupRequestAcceptance = spec.Binding, true
			plan.contributors = []registeredContributor{{descriptor: repo.Descriptor(), contributor: repo}}
			domain, err := NewPhoneEnrollmentDomain(repo, PhoneEnrollmentDomainConfig{NormalizationProfile: intent.NormalizationProfile,
				NormalizationVersion: intent.NormalizationVersion, CurrentIdentifierKeyVersion: 1,
				RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			if mode != "late-conflict" {
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'existing','active',1)`, string(intent.TenantID)); err != nil {
					t.Fatal(err)
				}
				if mode == "occupied" {
					if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version) VALUES($1,'existing','existing-phone','phone',$2,1,1,1)`, string(intent.TenantID), intent.CanonicalNumber); err != nil {
						t.Fatal(err)
					}
				} else {
					digest := identifierReuseDigest([32]byte{1}, intent.TenantID, identity.IdentifierPhone, intent.CanonicalNumber)
					if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until) VALUES($1,'existing','retired-phone','phone',1,1,true,$2,1,$3,clock_timestamp(),clock_timestamp()+interval '1 day')`, string(intent.TenantID), string(spec.Binding.CommandID), digest[:]); err != nil {
						t.Fatal(err)
					}
				}
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			w.state.ctx, w.state.cancel, w.state.tx = bounded, cancel, tx
			defer invalidateWork(w)
			if err := configureKernelWork(bounded, w); err != nil {
				t.Fatal(err)
			}
			w.state.delivery = &workDelivery{plan: deliveryTestPlan(), envelopes: make(map[uint16]DeliveryEnvelope)}
			available, err := w.SelectPhoneSignupNumber(bounded, owner, command, intent, domain)
			if err != nil || available != (mode == "late-conflict") {
				t.Fatal("original signup selection", available, err)
			}
			if mode == "late-conflict" {
				if err := w.StageDelivery(DeliveryEnvelope{KeyID: "test", Ciphertext: []byte{1}}); err != nil {
					t.Fatal("provisional encrypted delivery", err)
				}
				// An ordinary later contributor makes a conflicting provisional
				// directory write in the same transaction. The final selector must
				// reject the whole transaction, not silently discard only delivery.
				if _, err := w.Exec(bounded, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'provisional','active',1)`, string(intent.TenantID)); err != nil {
					t.Fatal(err)
				}
				if _, err := w.Exec(bounded, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version) VALUES($1,'provisional','provisional-phone','phone',$2,1,1,1)`, string(intent.TenantID), intent.CanonicalNumber); err != nil {
					t.Fatal(err)
				}
			}
			w.state.featureApplying, w.state.featureCommitting = false, true
			w.state.featureApplyCommand, w.state.featureCommitCommand = nil, &command
			available, err = w.SelectPhoneSignupNumber(bounded, owner, command, intent, domain)
			if mode == "late-conflict" {
				if available || err == nil || w.state.failed == nil || w.state.phoneSignupRequestAccepted {
					t.Fatal("late conflict became a neutral success after provisional effects", err)
				}
				if err := tx.Rollback(context.Background()); err != nil {
					t.Fatal(err)
				}
				invalidateWork(w)
				var effects int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.users WHERE tenant_id=$1`, string(intent.TenantID)).Scan(&effects); err != nil || effects != 0 || len(w.state.delivery.envelopes) != 0 {
					t.Fatal("late conflict retained provisional effects", err)
				}
				return
			}
			if available || err != nil || w.state.failed != nil || !w.state.phoneSignupRequestAccepted {
				t.Fatal("occupied or retired number did not preserve neutral selection", err)
			}
			if err := (&Coordinator{}).persistDelivery(w); err != nil {
				t.Fatal("declared neutral request required a delivery effect", err)
			}
			var status string
			if err := tx.QueryRow(ctx, `SELECT status FROM identity.users WHERE tenant_id=$1 AND user_id='existing'`, string(intent.TenantID)).Scan(&status); err != nil || status != "active" {
				t.Fatal("neutral selection changed existing account status", err)
			}
		})
	}
}
