package identity_test

import (
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func factorResetCascadeResult(t *testing.T) identity.CommandResult {
	t.Helper()
	r := featureResult()
	op := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	r.Binding.OperationID, r.Binding.SchemaID, r.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	r.Binding.RecordID = string(r.Binding.UserID)
	r.Binding.ActorID = "recovery-administrator"
	r.Binding.ActorKind = authorization.SubjectUser
	r.Feature = &identity.FeatureReceipt{Operation: op, BeforeVersion: 7, AfterVersion: 8}
	id, err := identity.ParseCascadeID("AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	r.Cascade = &identity.LifecycleCascadeAdmission{CascadeID: id, Generation: 1, Kind: identity.FactorResetCascade, TenantID: r.Binding.TenantID, UserID: r.Binding.UserID, AuthorityVersion: 8, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending}
	// Keep the expected product manifest independent of the function under test.
	for _, owner := range []string{"identity/mfa", "webauthn", "passkey", "identity/session", "identity/session/valkey", "audit"} {
		r.Cascade.Owners = append(r.Cascade.Owners, identity.RevocationOwnerReceipt{Owner: owner, Status: identity.RevocationPending})
	}
	return r
}

func TestFactorResetCascadeAdmitsOnlyExactPendingFactorTransition(t *testing.T) {
	r := factorResetCascadeResult(t)
	if err := r.Cascade.Validate(r.Binding); err != nil {
		t.Fatal("exact factor reset admission denied", err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal("committed factor transition denied", err)
	}
	for name, mutate := range map[string]func(*identity.CommandResult){
		"absent cascade":       func(r *identity.CommandResult) { r.Cascade = nil },
		"identifier invented":  func(r *identity.CommandResult) { r.Cascade.IdentifierID = identity.IdentifierID(r.Binding.UserID) },
		"individual factor":    func(r *identity.CommandResult) { r.Binding.RecordID = "AAAAAAAAAAAAAAAAAAAABA" },
		"foreign tenant":       func(r *identity.CommandResult) { r.Cascade.TenantID = "other-tenant" },
		"actor as target":      func(r *identity.CommandResult) { r.Cascade.UserID = identity.UserID(r.Binding.ActorID) },
		"wrong kind":           func(r *identity.CommandResult) { r.Cascade.Kind = identity.IdentifierRemovalCascade },
		"wrong generation":     func(r *identity.CommandResult) { r.Cascade.Generation++ },
		"missing cascade id":   func(r *identity.CommandResult) { r.Cascade.CascadeID = "" },
		"wrong manifest":       func(r *identity.CommandResult) { r.Cascade.ManifestVersion = "future-manifest" },
		"completed cleanup":    func(r *identity.CommandResult) { r.Cascade.Status = identity.RevocationCompleted },
		"unknown cleanup":      func(r *identity.CommandResult) { r.Cascade.Status = identity.RevocationUnknown },
		"unknown limitation":   func(r *identity.CommandResult) { r.Cascade.ExternalLimitations = []identity.PolicyReason{"unproved"} },
		"unadvanced authority": func(r *identity.CommandResult) { r.Cascade.AuthorityVersion = 1 },
		"wrong factor epoch":   func(r *identity.CommandResult) { r.Cascade.AuthorityVersion++ },
		"invented creation": func(r *identity.CommandResult) {
			r.Feature.BeforeVersion = 0
			r.Feature.AfterVersion = 1
			r.Cascade.AuthorityVersion = 1
		},
		"skipped epoch": func(r *identity.CommandResult) { r.Feature.AfterVersion++; r.Cascade.AuthorityVersion++ },
		"wrapped epoch": func(r *identity.CommandResult) {
			r.Feature.BeforeVersion = math.MaxUint64
			r.Feature.AfterVersion = 0
			r.Cascade.AuthorityVersion = 0
		},
		"nonhuman actor": func(r *identity.CommandResult) { r.Binding.ActorKind = authorization.SubjectServiceAccount },
	} {
		t.Run(name, func(t *testing.T) {
			r := factorResetCascadeResult(t)
			mutate(&r)
			if r.Validate() == nil {
				t.Fatal("invented factor reset admission accepted")
			}
		})
	}
	r.Feature.BeforeVersion, r.Feature.AfterVersion, r.Cascade.AuthorityVersion = math.MaxUint64-1, math.MaxUint64, math.MaxUint64
	if err := r.Validate(); err != nil {
		t.Fatal("full-width exact successor denied", err)
	}
}

func TestFactorResetCascadeRetainsEveryRequiredConsumerPending(t *testing.T) {
	for i, owner := range identity.FactorResetConsumers() {
		t.Run(owner, func(t *testing.T) {
			for _, status := range []identity.RevocationStatus{identity.RevocationCompleted, identity.RevocationUnknown, 0} {
				r := factorResetCascadeResult(t)
				r.Cascade.Owners[i].Status = status
				if r.Validate() == nil {
					t.Fatal("unproved consumer acknowledgement accepted")
				}
			}
			r := factorResetCascadeResult(t)
			r.Cascade.Owners = append(r.Cascade.Owners[:i:i], r.Cascade.Owners[i+1:]...)
			if r.Validate() == nil {
				t.Fatal("unavailable required consumer omitted")
			}
		})
	}
	for _, mutate := range []func(*identity.LifecycleCascadeAdmission){
		func(c *identity.LifecycleCascadeAdmission) { c.Owners[1] = c.Owners[0] },
		func(c *identity.LifecycleCascadeAdmission) { c.Owners[0], c.Owners[1] = c.Owners[1], c.Owners[0] },
		func(c *identity.LifecycleCascadeAdmission) {
			c.Owners = append(c.Owners, identity.RevocationOwnerReceipt{Owner: "other", Status: identity.RevocationPending})
		},
	} {
		r := factorResetCascadeResult(t)
		mutate(r.Cascade)
		if r.Validate() == nil {
			t.Fatal("substituted ordered consumer manifest accepted")
		}
	}
	consumers := identity.FactorResetConsumers()
	consumers[0] = "caller-mutated"
	r := factorResetCascadeResult(t)
	if err := r.Validate(); err != nil {
		t.Fatal("caller changed retained manifest", err)
	}
	clone := r.Cascade.Clone()
	clone.Owners[0].Status = identity.RevocationCompleted
	if r.Cascade.Owners[0].Status != identity.RevocationPending {
		t.Fatal("caller changed retained pending admission")
	}
}

func TestFactorResetReceiptRejectsUnsupportedSchemaWithoutCascadeFallback(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandResult){
		"owner": func(r *identity.CommandResult) { r.Feature.Operation.Owner = "identity/other" },
		"schema": func(r *identity.CommandResult) {
			r.Feature.Operation.SchemaID = "other-schema"
			r.Binding.SchemaID = "other-schema"
		},
		"schema version": func(r *identity.CommandResult) { r.Feature.Operation.SchemaVersion++; r.Binding.SchemaVersion++ },
		"version policy": func(r *identity.CommandResult) {
			r.Feature.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
		},
		"record policy": func(r *identity.CommandResult) {
			r.Feature.Operation.RecordRequirement, r.Binding.RecordID = identity.FeatureRecordOmitted, ""
			r.Feature.BeforeVersion, r.Feature.AfterVersion = 0, 0
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := factorResetCascadeResult(t)
			r.Cascade = nil
			mutate(&r)
			if r.Validate() == nil {
				t.Fatal("unsupported reset profile fabricated generic success")
			}
		})
	}
}

func TestFactorResetNoncommittedOutcomesCannotClaimAdmission(t *testing.T) {
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		r := factorResetCascadeResult(t)
		r.Outcome, r.AuditEventID = outcome, ""
		r.Feature.BeforeVersion, r.Feature.AfterVersion = 0, 0
		if outcome == identity.CommitOutcomeInProgress {
			r.RetryAfter = time.Second
		}
		if r.Validate() == nil {
			t.Fatal("noncommitted outcome invented pending cascade")
		}
		r.Cascade = nil
		if err := r.Validate(); err != nil {
			t.Fatal("noncommitted empty outcome denied", err)
		}
	}
}

func TestFactorResetCascadeRoundtripPreservesAdmissionWithoutIdentifier(t *testing.T) {
	r := factorResetCascadeResult(t)
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var restored identity.CommandResult
	if err := json.Unmarshal(wire, &restored); err != nil || restored.Validate() != nil || restored.Cascade.CascadeID != r.Cascade.CascadeID || restored.Cascade.IdentifierID != "" || restored.Cascade.AuthorityVersion != 8 {
		t.Fatal("durable reset admission lost exact factor scope", err)
	}
	identifier := removalCascadeResult(t)
	if err := identifier.Validate(); err != nil {
		t.Fatal("existing independent identifier authority semantics changed", err)
	}
	identifier.Cascade.Kind = identity.FactorResetCascade
	if identifier.Validate() == nil {
		t.Fatal("identifier command borrowed factor reset cascade")
	}
}
