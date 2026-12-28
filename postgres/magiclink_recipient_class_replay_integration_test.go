//go:build integration

package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestMagicLinkRecipientClassFrozenPlanReplay(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	for _, stored := range []struct {
		name  string
		class MagicLinkRecipientClass
	}{
		{"historical", MagicLinkRecipientClassUnspecified},
		{"existing", MagicLinkRecipientClassExisting},
		{"prospective", MagicLinkRecipientClassProspective},
	} {
		t.Run(stored.name, func(t *testing.T) {
			binding, _, plan := magicLinkIssuanceFixture(t)
			var err error
			binding.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding.AnonymousFlowID = string(binding.CommandID)
			plan.MagicLinkRequestAcceptance = true
			plan.CapabilityIssuance.MagicLinkRecipientClass = stored.class
			phase := &magicLinkSelectionNative{magicLinkIssuancePhase: magicLinkIssuancePhase{resetIssuancePhase{operation: plan.Feature.Operation}}}
			registry, err := NewContributorRegistry([]Contributor{repo, &resetSelectionAudit{}, &recoveryLifecyclePhase{}, phase, &issuanceSQLPhase{}})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := coordinator.ResolveIssuancePrivacy(t.Context()); err != nil {
				t.Fatal("resolve issuance privacy", err)
			}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: plan.Feature.Operation, Fields: []identity.FeatureField{{Name: "request", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "original-magic-link-request"}}}})
			if err != nil {
				t.Fatal(err)
			}
			plan.Contributors = registry.Descriptors()
			seed, err := securityMutationAudit(ctx, binding, 0, 0, time.Now().UTC().Truncate(time.Second), "committed", plan.Audits[0].EventType, plan.SubjectType, binding.AnonymousFlowID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(binding, plan.Feature.Operation, plan.SubjectType, seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
			if err != nil {
				t.Fatal("prepare final attachment", err)
			}
			request, err := prepareClaim(command, [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := claimFingerprint([32]byte{1}, request.canonical)
			frozen, err := encodeFeaturePlan(binding, fingerprint, plan)
			if err != nil {
				t.Fatal(err)
			}
			assertAdmitted := func(t *testing.T, admitted *admittedKernelPlan) {
				t.Helper()
				if admitted == nil {
					t.Fatal("missing admitted frozen plan")
				}
				snapshot := admitted.snapshot()
				wire, err := encodeFeaturePlan(binding, fingerprint, snapshot)
				if err != nil || !bytes.Equal(wire, frozen) || snapshot.Digest != sha256.Sum256(frozen) || snapshot.CapabilityIssuance.MagicLinkRecipientClass != stored.class {
					t.Fatal("admission replaced the frozen plan or digest", err)
				}
			}
			id, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
			assertPending := func(t *testing.T) {
				t.Helper()
				var wire []byte
				var pending bool
				if err := pool.Raw().QueryRow(ctx, `SELECT command_plan,state='pending' AND result IS NULL AND generation=1 FROM identity.commands WHERE command_id=$1`, id).Scan(&wire, &pending); err != nil || !pending || !bytes.Equal(wire, frozen) {
					t.Fatal("pending attachment lost its exact persisted authority", err)
				}
			}

			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			disposition, err := lockCommandClaim(ctx, tx, request, coordinator.keys)
			if err != nil || disposition != claimNew {
				t.Fatal("initial command claim", disposition, err)
			}
			if _, err := reserveJournal(ctx, tx, request, disposition, [16]byte{1}, time.Minute); err != nil {
				t.Fatal("initial pending journal", err)
			}
			admitted, err := coordinator.freezePlan(ctx, tx, binding, request, disposition, plan)
			if err != nil {
				t.Fatal("initial final attachment", err)
			}
			assertAdmitted(t, admitted)
			// The old worker committed its final attachment, but never called Begin.
			if err := tx.Commit(ctx); err != nil {
				t.Fatal("commit pending final attachment", err)
			}
			assertPending(t)

			for _, replay := range []struct {
				name           string
				class          MagicLinkRecipientClass
				changeIssuance bool
			}{
				{"unspecified", MagicLinkRecipientClassUnspecified, false},
				{"existing", MagicLinkRecipientClassExisting, false},
				{"prospective", MagicLinkRecipientClassProspective, false},
				{"different-grant", MagicLinkRecipientClassExisting, true},
			} {
				t.Run(replay.name, func(t *testing.T) {
					candidate := plan
					candidate.CapabilityIssuance = cloneCapabilityIssuancePlan(plan.CapabilityIssuance)
					candidate.CapabilityIssuance.MagicLinkRecipientClass = replay.class
					if replay.changeIssuance {
						candidate.CapabilityIssuance.Grants[0].ProofFingerprint[0]++
					}
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer tx.Rollback(ctx)
					disposition, err := lockCommandClaim(ctx, tx, request, coordinator.keys)
					if err != nil || disposition != claimReplay {
						t.Fatal("reopen exact logical command", disposition, err)
					}
					journal, err := reserveJournal(ctx, tx, request, disposition, [16]byte{2}, time.Minute)
					if err != nil || journal.disposition != journalBusy {
						t.Fatal("lock committed pending attachment", journal.disposition, err)
					}
					admitted, err := coordinator.freezePlan(ctx, tx, binding, request, disposition, candidate)
					wantConflict := replay.changeIssuance || stored.class != MagicLinkRecipientClassUnspecified && stored.class != replay.class
					if wantConflict {
						var conflict identity.ConflictError
						if !errors.As(err, &conflict) || admitted != nil {
							t.Fatal("different frozen authority did not conflict", err)
						}
					} else {
						if err != nil {
							t.Fatal("classification-only replay rejected historical attachment", err)
						}
						assertAdmitted(t, admitted)
					}
					if err := tx.Commit(ctx); err != nil {
						t.Fatal("finish attachment replay", err)
					}
					assertPending(t)
				})
			}
		})
	}
}
