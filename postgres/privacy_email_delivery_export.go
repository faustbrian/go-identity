package postgres

import (
	"context"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
)

type privacyEmailDeliveryExportContributor struct {
	source EmailDeliveryMetadataSource
	otp    *emailDeliveryOTPOrigins
}

var _ PrivacyExportStagedContributor = (*privacyEmailDeliveryExportContributor)(nil)

// NewEmailWithDeliveryHistoryPrivacyExportContributor explicitly combines the
// original birth-tracked email state/history with the actual retained delivery
// owner. Register only this email factory for the selected profile. Existing
// current-only/history-only factories and delivery workflows are unchanged.
func NewEmailWithDeliveryHistoryPrivacyExportContributor(source EmailDeliveryMetadataSource, options ...EmailDeliveryHistoryOption) (*privacyEmailDeliveryExportContributor, error) {
	if nilQueryDependency(source) {
		return nil, identity.InvalidInputError{Field: "email_delivery_metadata_source"}
	}
	p := &privacyEmailDeliveryExportContributor{source: source}
	for _, option := range options {
		if option == nil {
			return nil, identity.InvalidInputError{Field: "email_delivery_history_option"}
		}
		if err := option(p); err != nil {
			return nil, err
		}
	}
	return p, nil
}
func (*privacyEmailDeliveryExportContributor) Descriptor() ContributorDescriptor {
	return NewEmailPrivacyExportContributor().Descriptor()
}

func (p *privacyEmailDeliveryExportContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
	tenant, user, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if p == nil || nilQueryDependency(p.source) || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, invalidWork()
	}
	coverage, err := w.Query(ctx, p, emailVerificationCoverageSQL, string(tenant), string(user))
	if err != nil {
		return 0, err
	}
	if err := requireEmailVerificationCoverage(coverage); err != nil {
		return 0, err
	}
	lifecyclePosition, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return 0, err
	}
	reader := EmailDeliveryMetadataReadWork{state: &emailDeliveryMetadataReadState{cut: &w, participant: p, otp: p.otp}}
	metadata, err := p.source.CaptureEmailDeliveryMetadata(ctx, reader)
	if err != nil {
		return 0, err
	}
	deliveryPosition, err := emailDeliveryMetadataPosition(tenant, user, metadata)
	if err != nil {
		return 0, err
	}
	return emailDeliveryCombinedPosition(lifecyclePosition, deliveryPosition)
}

func (p *privacyEmailDeliveryExportContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	zero := PrivacyExportFragmentCapture{}
	tenant, user, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if p == nil || nilQueryDependency(p.source) {
		return zero, invalidWork()
	}
	if binding.ContributorID != p.Descriptor().Owner || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || binding.ContractMajor != 1 || binding.ContractMinor != 0 {
		return zero, invalidWork()
	}
	if binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		return zero, invalidWork()
	}
	// The combined profile must compare its actual two native frontiers, not
	// call the history-only helper that binds a single lifecycle position.
	rows, err := w.Query(ctx, p, privacyIdentifierFrontierSQL, string(tenant), string(user))
	if err != nil {
		return zero, err
	}
	lifecyclePosition, err := readPrivacyIdentifierFrontier(rows)
	if err != nil {
		return zero, err
	}
	reader := EmailDeliveryMetadataReadWork{state: &emailDeliveryMetadataReadState{fragment: &w, participant: p, otp: p.otp}}
	metadata, err := p.source.CaptureEmailDeliveryMetadata(ctx, reader)
	if err != nil {
		return zero, err
	}
	deliveryPosition, err := emailDeliveryMetadataPosition(tenant, user, metadata)
	if err != nil {
		return zero, err
	}
	position, err := emailDeliveryCombinedPosition(lifecyclePosition, deliveryPosition)
	if err != nil {
		return zero, err
	}
	if position != binding.Checkpoint.Position {
		return zero, identity.ConflictError{}
	}
	history, err := captureEmailHistoryContent(ctx, w, p, tenant, user)
	if err != nil {
		return zero, err
	}
	defer clear(history)
	if len(history) == 0 && len(metadata.Intents) == 0 {
		return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
	}
	var content struct {
		Schema      string                        `json:"schema"`
		Identifiers json.RawMessage               `json:"identifiers"`
		History     json.RawMessage               `json:"verification_history"`
		Delivery    []EmailDeliveryIntentMetadata `json:"delivery_history"`
	}
	content.Identifiers, content.History = json.RawMessage("[]"), json.RawMessage("[]")
	if len(history) != 0 {
		if err := json.Unmarshal(history, &content); err != nil {
			return zero, identity.UnavailableError{}
		}
	}
	content.Schema = "identity.email.lifecycle-export.v1"
	content.Delivery = metadata.Intents
	if content.Delivery == nil {
		content.Delivery = []EmailDeliveryIntentMetadata{}
	}
	wire, err := json.Marshal(content)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	defer clear(wire)
	// The fragment digest covers the concatenation, so a wire within one
	// chunk stages exactly as before and a larger one in ordered chunks.
	for _, chunk := range privacyFragmentChunks(wire, privacyFragmentChunkBytes) {
		if err := w.Stage(ctx, p, chunk); err != nil {
			return zero, err
		}
	}
	return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentData}, nil
}

// privacyFragmentChunks splits wire into ordered slices of at most size bytes,
// each a view of wire. Empty input yields no chunks.
func privacyFragmentChunks(wire []byte, size int) [][]byte {
	var chunks [][]byte
	for len(wire) > 0 {
		n := min(size, len(wire))
		chunks = append(chunks, wire[:n:n])
		wire = wire[n:]
	}
	return chunks
}
