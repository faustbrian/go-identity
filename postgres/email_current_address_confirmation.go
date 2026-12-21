package postgres

import (
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

const currentAddressChangeConfirmationSchema = "identity.email.change-request.current-confirm-v1"

// CurrentAddressChangeConfirmationOperation continues the original change
// request after explicit old-address proof. The candidate is still pending;
// this profile neither confirms the new address nor replaces the primary.
func CurrentAddressChangeConfirmationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-request", SchemaID: currentAddressChangeConfirmationSchema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// CurrentAddressChangeConfirmationIntent is original encrypted request metadata,
// not clearance. Previous is the exact verified primary addressed by the old
// proof. CandidateIntent commits to the complete original candidate, callback
// and initiating proof intent, not just its mailbox. It is never recomputed
// from a replacement request during restoration or retry.
type CurrentAddressChangeConfirmationIntent struct {
	RequestCommandID identity.CommandID
	Previous         RecipientRecord
	CandidateIntent  [32]byte
}

// CurrentAddressChangeConfirmationContributor is the selected managed email
// owner. Its pure mapper must authenticate original retained request custody
// and match the issuer's verified old-address proof to that request, tenant,
// previous versions and complete candidate intent. It must not readmit newer
// intent. Existing preparation/current session, fresh proof, factor, risk and
// final admission remain required. Only the coordinator consumes the old grant
// and attaches the candidate in the same Work. No caller callback or separate
// consuming transaction may replace that composition.
type CurrentAddressChangeConfirmationContributor interface {
	EmailAttachmentContributor
	FeaturePreparationContributor
	CurrentAddressChangeConfirmation(identity.Command) (CurrentAddressChangeConfirmationIntent, error)
}

// CurrentAddressChangeConfirmationFields returns copied scalar commitment
// fields alongside EmailAttachmentFields. It performs no IO, proof checking,
// authorization or mutation. Invalid original metadata returns a redacted error.
func CurrentAddressChangeConfirmationFields(s CurrentAddressChangeConfirmationIntent) ([]identity.FeatureField, error) {
	if _, err := identity.ParseCommandID(string(s.RequestCommandID)); err != nil {
		return nil, invalidEmailAttachment()
	}
	fields, err := CurrentAddressChangeRequestFields(s.Previous, s.CandidateIntent)
	if err != nil {
		return nil, err
	}
	return append(fields, identity.FeatureField{Name: "email-current-address.request-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.RequestCommandID)}}), nil
}

func currentAddressChangeConfirmationCommand(p EmailAttachmentContributor, command identity.Command, plan CommandPlan, attachment EmailAttachmentIntent) (CurrentAddressChangeConfirmationIntent, error) {
	owner, owned := p.(CurrentAddressChangeConfirmationContributor)
	spec, ok := commandFeature(command)
	preparation := plan.CapabilityIssuance == nil && plan.Delivery == nil
	if !owned || !ok || !validCurrentAddressChangeConfirmationPlan(spec.Binding, plan, preparation) {
		return CurrentAddressChangeConfirmationIntent{}, invalidEmailAttachment()
	}
	s, err := owner.CurrentAddressChangeConfirmation(command)
	fields, fieldErr := CurrentAddressChangeConfirmationFields(s)
	r := s.Previous
	b := spec.Binding
	expectedPrevious := ManagedEmailPrevious{ID: r.Identifier.ID, CanonicalAddress: r.Identifier.CanonicalValue, IdentifierVersion: r.Identifier.Version, VerificationVersion: r.Verification.Version, Primary: true}
	if err != nil || fieldErr != nil || spec.Operation != CurrentAddressChangeConfirmationOperation() || b.ValidateFor(spec.Operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) ||
		s.RequestCommandID == b.CommandID || b.TenantID != r.Query.TenantID || b.UserID != r.User.ID || b.RecordID == string(r.Identifier.ID) ||
		attachment.Previous != expectedPrevious || attachment.Change.ExpectedUserVersion != r.User.Version || attachment.Change.ExpectedAuthorityVersion != r.IdentifierAuthorityVersion {
		return CurrentAddressChangeConfirmationIntent{}, invalidEmailAttachment()
	}
	matched := 0
	for _, actual := range spec.Fields {
		if !strings.HasPrefix(actual.Name, "email-current-address.") {
			continue
		}
		found := false
		for _, expected := range fields {
			if actual.Name != expected.Name {
				continue
			}
			a, ea := encodeFeatureValue(actual.Value)
			b, eb := encodeFeatureValue(expected.Value)
			if ea != nil || eb != nil || !bytes.Equal(a, b) {
				return CurrentAddressChangeConfirmationIntent{}, invalidEmailAttachment()
			}
			found = true
			matched++
			break
		}
		if !found {
			return CurrentAddressChangeConfirmationIntent{}, invalidEmailAttachment()
		}
	}
	if matched != len(fields) {
		return CurrentAddressChangeConfirmationIntent{}, invalidEmailAttachment()
	}
	return s, nil
}

func admitCurrentAddressChangeConfirmationInput(ctx context.Context, w Work, command identity.Command, p *admittedKernelPlan, phase FeatureInputAdmissionContributor) error {
	if p.feature.Operation != CurrentAddressChangeConfirmationOperation() {
		return nil
	}
	owner, ok := phase.(CurrentAddressChangeConfirmationContributor)
	if !ok {
		return w.fail(ctx, invalidEmailAttachment())
	}
	i, _, err := emailAttachmentCommand(owner, command, p.snapshot())
	if err != nil {
		return w.fail(ctx, err)
	}
	s, err := currentAddressChangeConfirmationCommand(owner, command, p.snapshot(), i)
	if err != nil {
		return w.fail(ctx, err)
	}
	return w.requireRecipient(ctx, p.binding, s.Previous)
}

func (c *Coordinator) applyCurrentAddressChangeConfirmationProof(ctx context.Context, w Work) error {
	p := w.state.emailAttachment
	if p == nil || p.currentAddress == nil || p.proofConsumed || p.applied || p.proofFinalized {
		return w.fail(ctx, invalidEmailAttachment())
	}
	if err := c.runCapabilityExecution(ctx, w, false); err != nil {
		return err
	}
	p.proofConsumed = true
	return nil
}

func (c *Coordinator) finalizeCurrentAddressChangeConfirmation(w Work) error {
	if w.state.feature == nil || w.state.feature.Operation != CurrentAddressChangeConfirmationOperation() {
		return nil
	}
	p := w.state.emailAttachment
	if p == nil || p.currentAddress == nil || !p.proofConsumed || !p.applied || p.proofFinalized {
		return w.fail(w.state.ctx, invalidEmailAttachment())
	}
	if err := c.runCapabilityExecution(w.state.ctx, w, true); err != nil {
		return err
	}
	p.proofFinalized = true
	return nil
}

func currentAddressChangeConfirmationIssuanceSubject(s *workState, payload capability.Payload) (identity.UserID, error) {
	if s == nil || !s.featureApplying || s.featureApplyCommand == nil || s.emailAttachment == nil {
		return "", invalidWork()
	}
	p := s.emailAttachment
	if _, ok := s.featureInvocation.(CurrentAddressChangeConfirmationContributor); !ok || p.currentAddress == nil || !p.proofConsumed || p.proofFinalized ||
		string(p.intent.Change.ID) != s.binding.RecordID || payload.Resource != s.binding.RecordID || payload.CorrelationID != s.binding.CorrelationID ||
		payload.Operation != "identity.identifier.verify" || payload.Caveats["email.profile"] != "management-v1" || payload.Caveats["email.confirm_operation"] != "identity.email.change-confirm" {
		return "", invalidWork()
	}
	return s.binding.UserID, nil
}

// Format redacts mailbox, original request and candidate commitment metadata.
func (CurrentAddressChangeConfirmationIntent) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CurrentAddressChangeConfirmationIntent(redacted)"))
}

// MarshalJSON refuses implicit disclosure of original correlated intent.
func (CurrentAddressChangeConfirmationIntent) MarshalJSON() ([]byte, error) {
	return nil, invalidEmailAttachment()
}
