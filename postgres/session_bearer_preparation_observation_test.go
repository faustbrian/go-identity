package postgres

import (
	"bytes"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func bearerPreparationObservation(t *testing.T, issue bool) (identity.CommandBinding, CommandPlan, commandObservation) {
	t.Helper()
	binding, original, _ := bearerKernelPlans(t, issue)
	fingerprint := [32]byte{1}
	declaration, err := encodeFeaturePlan(binding, fingerprint, original)
	if err != nil {
		t.Fatal("freeze original bearer declaration", err)
	}
	claim, err := prepareClaim(featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: original.Feature.Operation}), fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	until, state, profile := now.Add(time.Second), "pending", int16(3)
	return binding, original, commandObservation{tenant: string(binding.TenantID), purpose: binding.OperationID,
		scope: claim.safeFields, fingerprint: fingerprint[:], state: &state, until: &until, now: now,
		preparationProfile: &profile, declaration: declaration}
}

func TestSessionBearerUnattachedPreparationPreservesOriginalOutcome(t *testing.T) {
	for _, issue := range []bool{false, true} {
		name := "authorize"
		if issue {
			name = "issue"
		}
		t.Run(name, func(t *testing.T) {
			binding, original, observed := bearerPreparationObservation(t, issue)
			query, _ := queryInputs(binding)
			for _, expired := range []bool{false, true} {
				candidate := observed
				if expired {
					until := observed.now.Add(-time.Second)
					candidate.until = &until
				}
				result, err := commandReceipt(query, candidate, nil)
				if err != nil || result.Binding != binding || result.Outcome != identity.CommitOutcomeInProgress || result.Feature == nil || result.Feature.Operation != original.Feature.Operation {
					t.Errorf("unattached bearer preparation lost its authoritative pending outcome: %v", err)
				}
			}
			plan, preparationOnly, err := observedCommandPlan(binding, &original.Feature.Operation, observed)
			if err != nil || !preparationOnly || plan.SessionBearerSourceVersion != 7 || plan.CapabilityIssuance != nil ||
				(issue && (plan.Capability == nil || *plan.Capability != *original.Capability)) || (!issue && plan.Capability != nil) {
				t.Errorf("unattached declaration lost its exact source or invented prepared output: %v", err)
			}
			state, class, version := "aborted", "denied", int32(1)
			observed.state, observed.class, observed.resultVersion = &state, &class, &version
			observed.result, err = encodeJournalResult(claimRequest{safeFields: observed.scope, feature: &original.Feature.Operation}, identity.CommandResult{
				Binding: binding, Outcome: identity.CommitOutcomeNotCommitted, Feature: &identity.FeatureReceipt{Operation: original.Feature.Operation},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := commandReceipt(query, observed, nil)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || result.Binding != binding || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Errorf("unattached bearer declaration lost its authoritative terminal noncommit: %v", err)
			}
			for _, historicalState := range []string{"pending", "aborted"} {
				candidate := observed
				candidate.state, candidate.preparationProfile, candidate.declaration = &historicalState, nil, nil
				var unavailable identity.UnavailableError
				if err := readObservedCounterPreparation(t.Context(), lostPreparationSnapshotReader{}, nil, &candidate); !errors.As(err, &unavailable) {
					t.Errorf("unattached %s bearer history omitted its retained declaration read: %v", historicalState, err)
				}
				candidate.plan = []byte{1}
				if err := readObservedCounterPreparation(t.Context(), lostPreparationSnapshotReader{}, nil, &candidate); err != nil {
					t.Errorf("attached history unnecessarily read the preparation declaration: %v", err)
				}
			}
		})
	}
}

func TestSessionBearerUnattachedPreparationRejectsForeignOrPreparedHistory(t *testing.T) {
	for _, issue := range []bool{false, true} {
		name := "authorize"
		if issue {
			name = "issue"
		}
		t.Run(name, func(t *testing.T) {
			binding, original, observed := bearerPreparationObservation(t, issue)
			foreign := binding
			foreign.RecordID = "other-source-session"
			foreignWire, err := encodeFeaturePlan(foreign, [32]byte(observed.fingerprint), original)
			if err != nil {
				t.Fatal("freeze foreign source declaration", err)
			}
			for control, mutate := range map[string]func(*commandObservation){
				"missing declaration":  func(o *commandObservation) { o.declaration = nil },
				"trailing declaration": func(o *commandObservation) { o.declaration = append(bytes.Clone(o.declaration), 0) },
				"foreign source":       func(o *commandObservation) { o.declaration = foreignWire },
				"foreign fingerprint":  func(o *commandObservation) { o.fingerprint = bytes.Repeat([]byte{2}, 32) },
				"zero source version": func(o *commandObservation) {
					original := append(cborText("source_version"), cborUint(7)...)
					zero := append(cborText("source_version"), cborUint(0)...)
					o.declaration = bytes.Replace(o.declaration, original, zero, 1)
				},
				"missing profile":              func(o *commandObservation) { o.preparationProfile = nil },
				"profile four":                 func(o *commandObservation) { profile := int16(4); o.preparationProfile = &profile },
				"committed without final plan": func(o *commandObservation) { state := "committed"; o.state = &state },
				"empty final attachment":       func(o *commandObservation) { o.plan = []byte{} },
			} {
				t.Run(control, func(t *testing.T) {
					candidate := observed
					mutate(&candidate)
					if _, _, err := observedCommandPlan(binding, &original.Feature.Operation, candidate); err == nil {
						t.Fatal("foreign or unauthenticated history yielded a preparation plan")
					}
				})
			}
			other := original.Feature.Operation
			other.SchemaVersion++
			if _, _, err := observedCommandPlan(binding, &other, observed); err == nil {
				t.Fatal("another feature schema borrowed bearer preparation")
			}
			if issue {
				base := original
				base.Capability, base.Contributors = nil, base.Contributors[:4]
				observed.declaration, err = encodeFeaturePlanMode(binding, [32]byte(observed.fingerprint), base, true)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := observedCommandPlan(binding, &original.Feature.Operation, observed); err == nil {
					t.Fatal("issuance borrowed a proof-free base declaration")
				}
			} else {
				_, _, final := bearerKernelPlans(t, false)
				observed.declaration, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), final)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := observedCommandPlan(binding, &original.Feature.Operation, observed); err == nil {
					t.Fatal("unattached authorization claimed an issued continuation")
				}
			}
		})
	}
}

func TestSessionBearerCommittedObservationStillRequiresFinalPlanAndExactSourceVersion(t *testing.T) {
	for _, issue := range []bool{false, true} {
		binding, original, observed := bearerPreparationObservation(t, issue)
		_, _, final := bearerKernelPlans(t, issue)
		state, class, version := "committed", "committed", int32(1)
		observed.state, observed.class, observed.resultVersion = &state, &class, &version
		result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "original-audit",
			Feature: &identity.FeatureReceipt{Operation: original.Feature.Operation, BeforeVersion: 7, AfterVersion: 7}}
		var err error
		observed.result, err = encodeJournalResult(claimRequest{safeFields: observed.scope, feature: &original.Feature.Operation}, result)
		if err != nil {
			t.Fatal(err)
		}
		query, _ := queryInputs(binding)
		if got, err := commandReceipt(query, observed, nil); err == nil || got.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("declaration-only history supplied a committed receipt")
		}
		observed.plan, err = encodeFeaturePlan(binding, [32]byte(observed.fingerprint), final)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := commandReceipt(query, observed, nil); err != nil || got.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("the precise final plan lost its committed receipt", err)
		}
		result.Feature.BeforeVersion, result.Feature.AfterVersion = 8, 8
		observed.result, err = encodeJournalResult(claimRequest{safeFields: observed.scope, feature: &original.Feature.Operation}, result)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := commandReceipt(query, observed, nil); err == nil || got.Outcome != identity.CommitOutcomeInvalid {
			t.Fatal("committed history substituted another source version")
		}
	}
}
