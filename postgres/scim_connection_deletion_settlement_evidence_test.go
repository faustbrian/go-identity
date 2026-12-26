package postgres

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func settlementEvidenceFixture(t *testing.T, connection string, commandID identity.CommandID) (SCIMConnectionDeletionSettlementExpectation, SCIMConnectionDeletionSettlementEvidence) {
	t.Helper()
	return settlementEvidenceFixtureFor(t, connection, commandID, false)
}

func settlementEvidenceFixtureFor(t *testing.T, connection string, commandID identity.CommandID, service bool) (SCIMConnectionDeletionSettlementExpectation, SCIMConnectionDeletionSettlementEvidence) {
	t.Helper()
	w, owner, command := scimSettlementTestWork(t, service)
	spec, _ := command.Feature()
	spec.Binding.RecordID, spec.Binding.CommandID = connection, commandID
	spec.Binding.CorrelationID = string(commandID)
	operation := spec.Operation
	_, _, plan := coordinatorFixture(t)
	plan.Feature = &FeatureRegistration{Operation: operation, Contributor: owner.Descriptor()}
	plan.Contributors = append(plan.Contributors, owner.Descriptor())
	plan.SubjectType = "scim_connection"
	plan.Lifecycle = &LifecyclePlan{EventType: "scim_connection.deleted.v1", BeforeVersion: 3, AfterVersion: 4}
	plan.Audits = append([]AuditPlan(nil), w.state.audits.plans...)
	record, err := securityMutationAudit(t.Context(), spec.Binding, 3, 4, providerDeletionLifecycleTime(), "committed", operation.OperationID, "scim_connection", connection, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := FeatureAuditBindingDigest(spec.Binding, operation, plan.SubjectType, record)
	if err != nil {
		t.Fatal(err)
	}
	plan.Audits[0].BindingDigest = digest
	fingerprint := [32]byte{7}
	encoded, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal(err)
	}
	scope := commandSafeFields(spec.Binding, &operation)
	result, err := encodeJournalResult(claimRequest{safeFields: scope, feature: &operation}, identity.CommandResult{
		Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "settlement-audit",
		Feature: &identity.FeatureReceipt{Operation: operation, BeforeVersion: 3, AfterVersion: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	eventID := lifecycleEventID(commandID, 0)
	expected := SCIMConnectionDeletionSettlementExpectation{TenantID: spec.Binding.TenantID, ConnectionID: connection,
		CommandID: commandID, CascadeID: testSCIMDeleteCascade, Generation: 1, BeforeVersion: 3, AfterVersion: 4, TerminalEventID: eventID}
	evidence := SCIMConnectionDeletionSettlementEvidence{Scope: scope, Fingerprint: fingerprint[:], Plan: encoded, Result: result,
		FingerprintKeyVersion: 1, State: "committed", TerminalClass: "committed", ResultVersion: 1,
		AuditEventID: "settlement-audit", AuditBindingDigest: digest[:], AuditRetentionPolicyVersion: 1,
		AuditCanonicalSHA256: bytes.Repeat([]byte{1}, 32), AuditIdentitySHA256: bytes.Repeat([]byte{1}, 32),
		OutboxEventID: eventID, OutboxCanonicalSHA256: bytes.Repeat([]byte{2}, 32)}
	return expected, evidence
}

func TestSCIMConnectionDeletionSettlementEvidenceAcceptsRetainedNativeHistory(t *testing.T) {
	expected, evidence := settlementEvidenceFixture(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg")
	if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, evidence); err != nil {
		t.Fatal("retained native history must not require pruned outbox or audit payloads", err)
	}
}

func TestSCIMConnectionDeletionSettlementEvidenceRejectsGenuineSiblingTransplant(t *testing.T) {
	expected, _ := settlementEvidenceFixture(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg")
	sibling, evidence := settlementEvidenceFixture(t, "AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAABA")
	if err := ValidateSCIMConnectionDeletionSettlementEvidence(sibling, evidence); err != nil {
		t.Fatal("counterexample must be genuine internally consistent sibling history", err)
	}
	// Simulate the original owner's terminal pointers being transplanted to a
	// genuine sibling command, event and versions; native RecordID must still bind.
	expected.CommandID, expected.TerminalEventID = sibling.CommandID, sibling.TerminalEventID
	if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, evidence); err == nil {
		t.Fatal("genuine sibling settlement was accepted for another connection")
	}
}

func TestSCIMConnectionDeletionSettlementEvidenceRejectsMismatchedProvenance(t *testing.T) {
	for _, name := range []string{"tenant", "command", "version", "event", "generation", "cascade", "state", "class", "result-version", "key-version", "audit-id", "audit-index", "audit-digest", "audit-policy", "audit-identity", "outbox-id", "outbox-index", "outbox-hash"} {
		t.Run(name, func(t *testing.T) {
			expected, evidence := settlementEvidenceFixture(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg")
			switch name {
			case "tenant":
				expected.TenantID = "other"
			case "command":
				expected.CommandID = "AAAAAAAAAAAAAAAAAAAABA"
			case "version":
				expected.BeforeVersion, expected.AfterVersion = 4, 5
			case "event":
				expected.TerminalEventID = string(bytes.Repeat([]byte{'a'}, 64))
			case "generation":
				expected.Generation = 2
			case "cascade":
				expected.CascadeID = "invalid"
			case "state":
				evidence.State = "pending"
			case "class":
				evidence.TerminalClass = "denied"
			case "result-version":
				evidence.ResultVersion = 2
			case "key-version":
				evidence.FingerprintKeyVersion = 0
			case "audit-id":
				evidence.AuditEventID = "another-audit"
			case "audit-index":
				evidence.AuditEventIndex = 1
			case "audit-digest":
				evidence.AuditBindingDigest = bytes.Repeat([]byte{3}, 32)
			case "audit-policy":
				evidence.AuditRetentionPolicyVersion = 2
			case "audit-identity":
				evidence.AuditIdentitySHA256 = bytes.Repeat([]byte{3}, 32)
			case "outbox-id":
				evidence.OutboxEventID = "another-event"
			case "outbox-index":
				evidence.OutboxEventIndex = 1
			case "outbox-hash":
				evidence.OutboxCanonicalSHA256 = make([]byte, 32)
			}
			var unavailable identity.UnavailableError
			if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, evidence); !errors.As(err, &unavailable) {
				t.Fatal("mismatched retained provenance must fail closed", err)
			}
		})
	}
}

func TestSCIMConnectionDeletionSettlementEvidenceRejectsDifferentNativeDeclarations(t *testing.T) {
	for _, name := range []string{"operation", "descriptor", "event", "version", "subject", "audit-action", "audit-binding"} {
		t.Run(name, func(t *testing.T) {
			expected, evidence := settlementEvidenceFixture(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg")
			switch name {
			case "operation":
				evidence.Scope = bytes.Replace(evidence.Scope, cborText("scim-connection-deletion-settlement-v1"), cborText("other-schema"), 1)
			case "descriptor":
				evidence.Plan = bytes.ReplaceAll(evidence.Plan, cborText("scim.connection-deletion-settlement"), cborText("scim.connection-deletion-other"))
			case "event":
				evidence.Plan = bytes.Replace(evidence.Plan, cborText("scim_connection.deleted.v1"), cborText("scim_connection.disabled.v1"), 1)
			case "version":
				evidence.Result = bytes.Replace(evidence.Result, []byte(`"AfterVersion":4`), []byte(`"AfterVersion":5`), 1)
			case "subject":
				evidence.Plan = bytes.Replace(evidence.Plan, cborText("scim_connection"), cborText("scim_user"), 1)
			case "audit-action":
				key := append(cborText("event_type"), cborText(scimConnectionDeletionSettlementPurpose)...)
				evidence.Plan = bytes.Replace(evidence.Plan, key, append(cborText("event_type"), cborText("identity.scim.other")...), 1)
			case "audit-binding":
				changed := bytes.Repeat([]byte{5}, 32)
				evidence.Plan = bytes.Replace(evidence.Plan, cborBytes(evidence.AuditBindingDigest), cborBytes(changed), 1)
				evidence.AuditBindingDigest = changed
			}
			if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, evidence); err == nil {
				t.Fatal("foreign native declaration was accepted")
			}
		})
	}
}

func TestSCIMConnectionDeletionSettlementEvidenceRejectsMalformedBounds(t *testing.T) {
	for _, name := range []string{"scope", "plan", "result", "fingerprint", "audit-digest", "audit-hash", "audit-identity", "outbox-hash"} {
		for _, size := range []int{0, 1, 31, 33, 65537} {
			t.Run(name+"/"+strconv.Itoa(size), func(t *testing.T) {
				expected, evidence := settlementEvidenceFixture(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg")
				malformed := bytes.Repeat([]byte{0xff}, size)
				switch name {
				case "scope":
					evidence.Scope = malformed
				case "plan":
					evidence.Plan = malformed
				case "result":
					evidence.Result = malformed
				case "fingerprint":
					evidence.Fingerprint = malformed
				case "audit-digest":
					evidence.AuditBindingDigest = malformed
				case "audit-hash":
					evidence.AuditCanonicalSHA256 = malformed
				case "audit-identity":
					evidence.AuditIdentitySHA256 = malformed
				case "outbox-hash":
					evidence.OutboxCanonicalSHA256 = malformed
				}
				if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, evidence); err == nil {
					t.Fatal("malformed retained bytes were accepted")
				}
			})
		}
	}
}

// The organization deletion service actor's retained settlement is terminal
// evidence for its connection like the administrator's.
func TestSCIMOrganizationDeletionSettlementEvidenceIsAccepted(t *testing.T) {
	expected, evidence := settlementEvidenceFixtureFor(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", true)
	if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, evidence); err != nil {
		t.Fatal("the service actor's settlement was refused as terminal evidence", err)
	}
	human, _ := settlementEvidenceFixtureFor(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", false)
	_, humanEvidence := settlementEvidenceFixtureFor(t, "AAAAAAAAAAAAAAAAAAAAAQ", "AAAAAAAAAAAAAAAAAAAAAg", false)
	if err := ValidateSCIMConnectionDeletionSettlementEvidence(human, humanEvidence); err != nil {
		t.Fatal("the administrator's settlement evidence changed", err)
	}
	// A service settlement's plan under the administrator's audit digest is
	// refused: the actor kind is bound.
	mixed := evidence
	mixed.AuditBindingDigest = humanEvidence.AuditBindingDigest
	if err := ValidateSCIMConnectionDeletionSettlementEvidence(expected, mixed); err == nil {
		t.Fatal("a service settlement was accepted with another audit binding")
	}
}
