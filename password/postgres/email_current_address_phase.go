package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

var _ kernel.CurrentAddressChangeRequestContributor = (*emailManagementPhase)(nil)
var _ kernel.CurrentAddressChangeConfirmationContributor = (*emailManagementPhase)(nil)

func (p *emailManagementPhase) ValidateCurrentAddressChangeRequest(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.currentAddress == nil || p.currentAddress.confirmation {
		return password.ErrPasswordWork
	}
	return p.ValidateFeatureCommand(c, plan)
}

func (p *emailManagementPhase) CurrentAddressChangeConfirmation(c identity.Command) (kernel.CurrentAddressChangeConfirmationIntent, error) {
	if p == nil || p.currentAddress == nil || !p.currentAddress.confirmation || c != p.command {
		return kernel.CurrentAddressChangeConfirmationIntent{}, password.ErrPasswordWork
	}
	return p.currentAddress.original, nil
}

func (p *emailManagementPhase) validateCurrentAddressPlan(spec identity.FeatureCommandSpec, plan kernel.CommandPlan) error {
	if p.currentAddress == nil {
		if plan.Capability != nil {
			return password.ErrPasswordWork
		}
		return nil
	}
	v := p.currentAddress
	op := kernel.CurrentAddressChangeRequestOperation()
	fields, err := kernel.CurrentAddressChangeRequestFields(v.original.Previous, v.original.CandidateIntent)
	if v.confirmation {
		op = kernel.CurrentAddressChangeConfirmationOperation()
		fields, err = kernel.CurrentAddressChangeConfirmationFields(v.original)
		if v.proof == nil || plan.Capability == nil || *v.proof != *plan.Capability {
			return password.ErrPasswordWork
		}
	} else if plan.Capability != nil {
		return password.ErrPasswordWork
	}
	if err != nil || spec.Operation != op || !currentAddressFieldsMatch(spec, fields) {
		return password.ErrPasswordWork
	}
	return nil
}

func (p *emailManagementPhase) requireCurrentAddress(ctx context.Context, w kernel.Work) error {
	if p.currentAddress == nil || p.currentAddress.confirmation {
		return nil
	}
	v := p.currentAddress.original
	return w.RequireCurrentAddressChangeRequest(ctx, p, v.Previous, v.CandidateIntent)
}

func (p *emailManagementPhase) issuancePurpose() string {
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return "identity.email.change-request"
	}
	return "identity.identifier.verify"
}
func (p *emailManagementPhase) deliveryPurpose() string {
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return "identity.email.current-address-confirmation"
	}
	return "identity.email.verification-request"
}
func (p *emailManagementPhase) deliveryConfig() SignupDeliveryConfig {
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return p.service.currentAddress.delivery
	}
	return p.service.config().Delivery
}
func (p *emailManagementPhase) deliveryAddress() string {
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return p.currentAddress.original.Previous.Identifier.CanonicalValue
	}
	return p.link.Payload.CanonicalAddress.Record().Value
}
func (p *emailManagementPhase) deliveryIdentifier() identity.IdentifierID {
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return p.currentAddress.original.Previous.Identifier.ID
	}
	return p.link.IdentifierID
}
func (p *emailManagementPhase) outputPayload() (capability.Payload, error) {
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return currentAddressPayload(p.service.config(), p.currentAddress.original, p.link.IssuedAt, p.link.ExpiresAt)
	}
	return p.service.payload(p.link)
}
func (p *emailManagementPhase) authorizeOutputGrant(grant capability.Grant, now time.Time) error {
	if p.currentAddress == nil || p.currentAddress.confirmation {
		return p.service.policy.Authorize(grant, p.link, now)
	}
	expected, err := p.outputPayload()
	actual := grant.Payload()
	if err != nil || !now.Before(expected.ExpiresAt) || now.Before(expected.NotBefore) {
		return password.ErrPasswordWork
	}
	// The issuer adds its random ID. Every owner-selected payload field must
	// remain exact, including original request correlation and all nine caveats.
	expected.ID = actual.ID
	if !reflect.DeepEqual(expected, actual) {
		return password.ErrPasswordWork
	}
	return nil
}

func sameCurrentAddressCustody(a, b *emailCurrentAddressStored) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *EmailManagementService) validateCurrentAddressOutput(stored emailManagementOutput) error {
	if s.currentAddress == nil {
		if stored.CurrentAddress != nil {
			return password.ErrPasswordWork
		}
		return nil
	}
	v, err := stored.CurrentAddress.restore()
	if err != nil {
		return password.ErrPasswordWork
	}
	spec := stored.Spec
	op := spec.Operation
	r := v.original.Previous
	b := spec.Binding
	if b.TenantID != r.Query.TenantID || b.UserID != r.User.ID {
		return password.ErrPasswordWork
	}
	var fields []identity.FeatureField
	switch op {
	case kernel.CurrentAddressChangeRequestOperation():
		if b.RecordID != string(r.Identifier.ID) || b.CommandID != v.original.RequestCommandID {
			return password.ErrPasswordWork
		}
		fields, err = kernel.CurrentAddressChangeRequestFields(r, v.original.CandidateIntent)
	case kernel.CurrentAddressChangeConfirmationOperation():
		if b.RecordID != string(v.candidate) || b.CommandID == v.original.RequestCommandID {
			return password.ErrPasswordWork
		}
		fields, err = kernel.CurrentAddressChangeConfirmationFields(v.original)
	default:
		return password.ErrPasswordWork
	}
	if err != nil || !currentAddressFieldsMatch(spec, fields) {
		return password.ErrPasswordWork
	}
	values := currentAddressFieldValues(spec.Fields)
	id := values["email-attachment.identifier"]
	previous := values["email-attachment.previous-id"]
	userVersion := values["email-attachment.user-version"]
	authority := values["email-attachment.authority-version"]
	if id.Kind != identity.FeatureText || id.Text != string(v.candidate) || previous.Kind != identity.FeatureText || previous.Text != string(r.Identifier.ID) || userVersion.Kind != identity.FeatureUint64 || userVersion.Uint64 != r.User.Version || authority.Kind != identity.FeatureUint64 || authority.Uint64 != r.IdentifierAuthorityVersion {
		return password.ErrPasswordWork
	}
	return nil
}

// The intent commitment includes original signed-primary fields, candidate,
// callback and fixed selected composition. It is not a bearer or proof.
func currentAddressCommitment(spec identity.FeatureCommandSpec) ([32]byte, error) {
	// Kept as a dedicated pure seam for bounded custody tests.
	wire, err := json.Marshal(spec)
	defer clear(wire)
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	return sha256.Sum256(wire), nil
}

func (p *emailManagementPhase) currentAddressAuditDeclaration(spec identity.FeatureCommandSpec, contributors []kernel.ContributorDescriptor, before, after uint64) (kernel.CommandPlan, error) {
	b := spec.Binding
	const action = "identity.identifier.request_verification"
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, password.ErrPasswordWork
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.link.IssuedAt.UTC().Truncate(time.Microsecond), Action: action, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "identifier", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "identifier", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(after, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, password.ErrPasswordWork
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, spec.Operation, "identifier", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: contributors, Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: spec.Operation}, SubjectType: "identifier", Lifecycle: &kernel.LifecyclePlan{BeforeVersion: before, AfterVersion: after}, Audits: []kernel.AuditPlan{{EventType: action, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}, nil
}
