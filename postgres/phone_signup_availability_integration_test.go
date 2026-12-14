//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Kernel-only synthetic customer storage: actual pre-auth possession, canonical
// phone commitment, OTP generation and delivery are proved by their native owner.
func TestPhoneSignupAvailabilityPostgres(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, identifierRetirementSQL); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"available", "pending-occupant", "verified-occupant", "inactive-occupant", "foreign-tenant", "live-retirement", "expired-retirement", "unavailable-retirement-key", "occupied-after-preparation"} {
		t.Run(mode, func(t *testing.T) {
			_, owner, command, intent, _ := phoneSignupAvailabilityFixture(t, "prepare")
			binding, _ := command.Feature()
			intent.TenantID = identity.TenantID("phone-signup-" + mode)
			binding.Binding.TenantID = intent.TenantID
			command = phoneSignupAvailabilityCommand(t, binding)
			domain, err := NewPhoneEnrollmentDomain(repo, PhoneEnrollmentDomainConfig{NormalizationProfile: intent.NormalizationProfile, NormalizationVersion: 1, CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			occupy := func() {
				t.Helper()
				tenant, status, verification := string(intent.TenantID), "active", 1
				if mode == "foreign-tenant" {
					tenant += "-other"
				}
				if mode == "inactive-occupant" {
					status = "banned"
				}
				if mode == "verified-occupant" {
					verification = 2
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'synthetic-customer',$2,1)`, tenant, status); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version,verified,verified_at) VALUES($1,'synthetic-customer','existing-phone','phone',$2,1,$3::smallint,1,$3::smallint=2,CASE WHEN $3::smallint=2 THEN clock_timestamp() ELSE NULL END)`, tenant, intent.CanonicalNumber, verification); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "pending-occupant" || mode == "verified-occupant" || mode == "inactive-occupant" || mode == "foreign-tenant" {
				occupy()
			}
			if mode == "live-retirement" || mode == "expired-retirement" || mode == "unavailable-retirement-key" {
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'retired-customer','active',1)`, string(intent.TenantID)); err != nil {
					t.Fatal(err)
				}
				digest := identifierReuseDigest([32]byte{1}, intent.TenantID, identity.IdentifierPhone, intent.CanonicalNumber)
				version, interval := uint32(1), "1 day"
				if mode == "unavailable-retirement-key" {
					version = 2
				}
				if mode == "expired-retirement" {
					interval = "-1 day"
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until) VALUES($1,'retired-customer','retired-phone','phone',1,1,true,$2,$3,$4,clock_timestamp()-interval '2 days',clock_timestamp()+$5::interval)`, string(intent.TenantID), string(binding.Binding.CommandID), version, digest[:], interval); err != nil {
					t.Fatal(err)
				}
			}
			check := func(phase string, wantAvailable bool) {
				t.Helper()
				w, _, _, _, _ := phoneSignupAvailabilityFixture(t, phase)
				w.state.binding, w.state.featureInvocation = binding.Binding, owner
				w.state.execution.reservation.plan.binding = binding.Binding
				w.state.execution.reservation.plan.contributors = []registeredContributor{{descriptor: repo.Descriptor(), contributor: repo}}
				w.state.featurePreparationCommand, w.state.featureApplyCommand, w.state.featureCommitCommand = nil, nil, nil
				switch phase {
				case "prepare":
					w.state.featurePreparationCommand = &command
				case "apply":
					w.state.featureApplyCommand = &command
				case "commit":
					w.state.featureCommitCommand = &command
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
				gate, ok := any(w).(phoneSignupAvailability)
				if !ok {
					t.Fatal("native phone signup has no transactional number availability gate")
				}
				var available bool
				if phase == "prepare" {
					available, err = gate.AdmitPhoneSignupNumber(bounded, owner, command, intent, domain)
				} else {
					available, err = gate.SelectPhoneSignupNumber(bounded, owner, command, intent, domain)
				}
				if mode == "unavailable-retirement-key" {
					if available || err == nil || w.state.failed == nil {
						t.Fatal("missing retained key did not fail closed", err)
					}
					return
				}
				if err != nil || available != wantAvailable || w.state.failed != nil {
					t.Fatal("private signup number selection", available, err)
				}
				var users int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM identity.users WHERE tenant_id=$1`, string(intent.TenantID)).Scan(&users); err != nil {
					t.Fatal(err)
				}
				wantUsers := 1
				if mode == "available" || mode == "foreign-tenant" || mode == "occupied-after-preparation" && phase == "prepare" {
					wantUsers = 0
				}
				if users != wantUsers || w.state.creation != nil || w.state.phoneEnrollment != nil || w.state.issuance != nil || w.state.delivery != nil {
					t.Fatal("availability created a user or staged phone/OTP/delivery effects")
				}
			}
			available := mode == "available" || mode == "foreign-tenant" || mode == "expired-retirement" || mode == "occupied-after-preparation"
			check("prepare", available)
			if mode == "occupied-after-preparation" {
				occupy()
				available = false
			}
			check("apply", available)
			check("commit", available)
		})
	}
}
