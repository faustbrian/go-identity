package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func privacyPasswordOriginFixture(t *testing.T, change func(*identity.FeatureCommandSpec, *CommandPlan)) (identity.PrivacyExportRequestCommand, identity.CommandID, commandObservation) {
	t.Helper()
	command := recordPrivacy(t, nil, nil, "privacy-origin-key")
	request, _ := command.RequestPrivacyExport()
	origin := identity.CommandID("AwMDAwMDAwMDAwMDAwMDAw")
	return request, origin, privacyPasswordOriginObservation(t, request, origin, change)
}

func privacyPasswordOriginObservation(t *testing.T, request identity.PrivacyExportRequestCommand, origin identity.CommandID, change func(*identity.FeatureCommandSpec, *CommandPlan)) commandObservation {
	t.Helper()
	spec := featureCodecSpec()
	spec.Binding = request.Binding
	spec.Binding.CommandID, spec.Binding.RecordID, spec.Binding.CorrelationID = origin, string(origin), string(origin)
	spec.Binding.OperationID, spec.Binding.SchemaID = "identity.password.verify", "password-verify"
	spec.Operation = identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.verify", SchemaID: "password-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	_, _, plan := coordinatorFixture(t)
	plan.Feature = &FeatureRegistration{Operation: spec.Operation, Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1}}
	plan.Contributors = append(plan.Contributors, plan.Feature.Contributor)
	plan.SubjectType = "proof"
	plan.Audits[0].EventType, plan.Audits[0].RetentionClass = "identity.password.verify", "protected"
	plan.Lifecycle = &LifecyclePlan{EventType: "password.verified.v1", AfterVersion: 1}
	plan.CapabilityIssuance = issuanceTestPlan()
	grant := &plan.CapabilityIssuance.Grants[0]
	signed := request.Proof.Payload()
	grant.CapabilityID, grant.Purpose = signed.ID, privacyExportRequestOperation
	grant.ReplayKeyVersion, grant.ProofFingerprint = 7, request.Proof.EnvelopeDigest()
	grant.MaxUses, grant.ExpiresAt = signed.MaxUses, signed.ExpiresAt
	plan.Contributors = append(plan.Contributors, plan.CapabilityIssuance.Contributor)
	if change != nil {
		change(&spec, &plan)
	}
	claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
	if err != nil {
		t.Fatal("original password claim", err)
	}
	fingerprint := claimFingerprint([32]byte{1}, claim.canonical)
	wire, err := encodeFeaturePlan(spec.Binding, fingerprint, plan)
	if err != nil {
		t.Fatal("original password plan", err)
	}
	result := identity.CommandResult{Binding: spec.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "original-password-audit", Feature: &identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: plan.Lifecycle.BeforeVersion, AfterVersion: plan.Lifecycle.AfterVersion}}
	body, err := encodeJournalResult(claim, result)
	if err != nil {
		t.Fatal("original password result", err)
	}
	now := time.Unix(1000, 0).UTC()
	state, class, version := "committed", "committed", int32(1)
	observed := commandObservation{tenant: string(spec.Binding.TenantID), purpose: spec.Binding.OperationID, scope: claim.safeFields, state: &state, until: &now, now: now, resultVersion: &version, class: &class, result: body, plan: wire, fingerprint: fingerprint[:], fingerprintKeyVersion: 1}
	return observed
}

func TestPrivacyExportPasswordOriginRequiresExactNativeCommittedIssuance(t *testing.T) {
	for _, variant := range []struct {
		name   string
		change func(*identity.FeatureCommandSpec, *CommandPlan)
	}{
		{name: "original password origin"},
		{name: "different command", change: func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.CommandID = "BAQEBAQEBAQEBAQEBAQEBA" }},
		{name: "different tenant", change: func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.TenantID = "different-tenant" }},
		{name: "different user", change: func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.UserID = "different-user" }},
		{name: "different actor", change: func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.ActorID = "different-actor" }},
		{name: "service actor", change: func(s *identity.FeatureCommandSpec, _ *CommandPlan) {
			s.Binding.ActorKind = authorization.SubjectServiceAccount
		}},
		{name: "different record", change: func(s *identity.FeatureCommandSpec, _ *CommandPlan) { s.Binding.RecordID = "different-record" }},
		{name: "different operation", change: func(s *identity.FeatureCommandSpec, p *CommandPlan) {
			s.Binding.OperationID, s.Operation.OperationID = "identity.password.change", "identity.password.change"
			p.Feature.Operation = s.Operation
		}},
		{name: "different schema", change: func(s *identity.FeatureCommandSpec, p *CommandPlan) {
			s.Binding.SchemaID, s.Operation.SchemaID = "different-password-schema", "different-password-schema"
			p.Feature.Operation = s.Operation
		}},
		{name: "different feature owner", change: func(s *identity.FeatureCommandSpec, p *CommandPlan) {
			s.Operation.Owner = "identity/other"
			p.Feature.Operation = s.Operation
			p.Feature.Contributor.Owner = "identity/other/postgres"
			p.Contributors[3] = p.Feature.Contributor
		}},
		{name: "different native participant", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Feature.Contributor.ContractID = "identity.password"
			p.Contributors[3] = p.Feature.Contributor
		}},
		{name: "different subject", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.SubjectType = "credential" }},
		{name: "unprotected audit", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Audits[0].RetentionClass = "standard" }},
		{name: "different audit", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Audits[0].EventType = "identity.password.change"
		}},
		{name: "different transition", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) { p.Lifecycle.EventType = "password.changed.v1" }},
		{name: "different transition versions", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.Lifecycle.BeforeVersion, p.Lifecycle.AfterVersion = 2, 3
		}},
		{name: "missing issuance", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.CapabilityIssuance = nil
			p.Contributors = p.Contributors[:4]
		}},
		{name: "additional issuance", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			other := p.CapabilityIssuance.Grants[0]
			other.CapabilityID, other.ReplayDigest = "other-proof", [32]byte{9}
			p.CapabilityIssuance.Grants = append(p.CapabilityIssuance.Grants, other)
		}},
		{name: "wrong issued purpose", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.identifier.verify"
		}},
		{name: "wrong issued proof", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].ProofFingerprint = [32]byte{9}
		}},
		{name: "wrong issued ID", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].CapabilityID = "other-proof"
		}},
		{name: "wrong replay version", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].ReplayKeyVersion++
		}},
		{name: "different expiry", change: func(_ *identity.FeatureCommandSpec, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].ExpiresAt = p.CapabilityIssuance.Grants[0].ExpiresAt.Add(time.Second)
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			request, origin, observed := privacyPasswordOriginFixture(t, variant.change)
			err := checkPrivacyExportPasswordOrigin(request, origin, 7, observed, nil)
			if variant.change == nil {
				if err != nil {
					t.Fatal("original committed password issuance denied", err)
				}
			} else if err == nil {
				t.Fatal("unrelated origin authorized privacy export")
			}
		})
	}
}

func TestPrivacyExportPasswordOriginDeniesAbsentUncommittedAndUnreadableHistory(t *testing.T) {
	for _, variant := range []struct {
		name   string
		change func(*commandObservation)
		read   error
	}{
		{name: "missing", read: pgx.ErrNoRows},
		{name: "read failure", read: errors.New("private SQL diagnostic")},
		{name: "retired", change: func(o *commandObservation) { o.retired = true }},
		{name: "wrong retained purpose", change: func(o *commandObservation) { o.purpose = "identity.user.create" }},
		{name: "pending", change: func(o *commandObservation) {
			state := "pending"
			o.state, o.class, o.resultVersion, o.result = &state, nil, nil, nil
		}},
		{name: "aborted", change: func(o *commandObservation) { state := "aborted"; o.state = &state }},
		{name: "missing journal", change: func(o *commandObservation) { o.state = nil }},
		{name: "missing plan", change: func(o *commandObservation) { o.plan = nil }},
		{name: "malformed receipt", change: func(o *commandObservation) { o.result = []byte("private malformed result") }},
	} {
		t.Run(variant.name, func(t *testing.T) {
			request, origin, observed := privacyPasswordOriginFixture(t, nil)
			if variant.change != nil {
				variant.change(&observed)
			}
			err := checkPrivacyExportPasswordOrigin(request, origin, 7, observed, variant.read)
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("unproven origin survived or disclosed private diagnostics")
			}
		})
	}
}
