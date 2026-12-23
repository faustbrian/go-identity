package identity

import (
	"context"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
)

// ResourceAttributeProcessorConfig selects one non-user resource owner's exact
// create/update/read operations. No defaults or caller-selected action/type are
// accepted. All callbacks must be bounded, side-effect-free and concurrency-safe.
// The resource owner retains authentication, lifecycle and durable version fences.
type ResourceAttributeProcessorConfig struct {
	ResourceType                           authorization.ResourceType
	CreateAction, UpdateAction, ReadAction authorization.Action
	Clock                                  clock.Clock
	MaximumDuration                        time.Duration
	PolicyID                               string
	PolicyVersion                          uint64
	RedactionReasons                       []PolicyReason
	ValidateCanonicalResourceID            func(context.Context, string) error
	ValidateValue                          ValidateAttributeFunc
}

// ResourceAttributePrepareRequest is trusted owner composition, never client
// authority. Updates are whole-value replacements; omission defaults only on
// the configured create operation. False/zero/empty presence is preserved.
type ResourceAttributePrepareRequest struct {
	TenantID      TenantID
	ResourceID    string
	SchemaVersion uint32
	Updates       []AttributeUpdate
	Context       authorization.DecisionContext
}

// ResourceAttributeProjectRequest supplies an authoritative current snapshot.
// Values are validated before output policy and redaction. These fields neither
// authenticate the actor nor establish the snapshot's lifecycle/version freshness.
type ResourceAttributeProjectRequest struct {
	TenantID      TenantID
	ResourceID    string
	SchemaVersion uint32
	Values        []AttributeUpdate
	Context       authorization.DecisionContext
}

// ResourceAttributeProcessor shares the user processor's declared field kinds,
// bounds, normalization and per-field write policy without impersonating a user
// target. It owns no persistence, command, authentication or permission cache.
type ResourceAttributeProcessor struct {
	fields *AttributeProcessor
	redact RedactFunc
	config ResourceAttributeProcessorConfig
}

// NewResourceAttributeProcessor snapshots a non-user schema and exact policy.
// Self writes have user-target semantics and are rejected here; existing
// AttributeProcessor remains their sole owner. Administrator/system classes are
// required policy metadata, never roles inferred from the caller or resource.
func NewResourceAttributeProcessor(schema AttributeSchema, authorize authorization.Service, normalize NormalizeAttributeFunc, redact RedactFunc, config ResourceAttributeProcessorConfig) (*ResourceAttributeProcessor, error) {
	missingDependency := nilDependency(authorize) || nilDependency(config.Clock) || normalize == nil || redact == nil || config.ValidateCanonicalResourceID == nil || config.ValidateValue == nil
	invalidPolicy := config.PolicyVersion == 0 || !validDirectoryID(config.PolicyID)
	invalidResource := !validDirectoryID(string(config.ResourceType)) || config.ResourceType == "identity.user"
	if missingDependency || invalidPolicy || invalidResource || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute {
		return nil, InvalidInputError{Field: "resource_attribute_configuration"}
	}
	actions := []authorization.Action{config.CreateAction, config.UpdateAction, config.ReadAction}
	for i, action := range actions {
		if !validDirectoryID(string(action)) || slices.Contains(actions[:i], action) {
			return nil, InvalidInputError{Field: "resource_attribute_actions"}
		}
	}
	if len(config.RedactionReasons) == 0 || len(config.RedactionReasons) > 32 {
		return nil, InvalidInputError{Field: "redaction_reasons"}
	}
	for i, reason := range config.RedactionReasons {
		if len(reason) > 64 || !validDirectoryID(string(reason)) || slices.Contains(config.RedactionReasons[:i], reason) {
			return nil, InvalidInputError{Field: "redaction_reasons"}
		}
	}
	if err := schema.Validate(); err != nil {
		return nil, err
	}
	schema.Fields = slices.Clone(schema.Fields)
	for i := range schema.Fields {
		if schema.Fields[i].WriteAuthorization == FieldWriteSelf {
			return nil, InvalidInputError{Field: "resource_attribute_self_write"}
		}
		schema.Fields[i].Default = cloneAttribute(schema.Fields[i].Default)
	}
	config.RedactionReasons = slices.Clone(config.RedactionReasons)
	fields := &AttributeProcessor{schema: schema, authorize: authorize, normalize: normalize, config: AttributeProcessorConfig{Clock: config.Clock, MaximumDuration: config.MaximumDuration, PolicyVersion: config.PolicyVersion, ValidateValue: config.ValidateValue}}
	return &ResourceAttributeProcessor{fields: fields, redact: redact, config: config}, nil
}

type attributePreparation struct {
	SchemaVersion uint32
	Updates       []AttributeUpdate
	Context       authorization.DecisionContext
	TargetID      string
	Defaults      bool
}

// Prepare returns independent normalized values after exact scope and operation
// plus every caller-supplied field's upstream Allow. Creation defaults are
// server-applied: they are value-validated but skip write authorization and
// are absent from identity.fields.*. Original user limits are unchanged. No partial values survive denial, cancellation or callback panic.
func (p *ResourceAttributeProcessor) Prepare(ctx context.Context, r ResourceAttributePrepareRequest) (out []AttributeUpdate, err error) {
	defer func() {
		if recover() != nil {
			out = nil
			err = UnavailableError{}
		}
	}()
	if p == nil || ctx == nil {
		return nil, InvalidInputError{Field: "attribute_context"}
	}
	if r.Context.Request.Action != p.config.CreateAction && r.Context.Request.Action != p.config.UpdateAction {
		return nil, InvalidInputError{Field: "attribute_operation"}
	}
	if err := validateQueryContext(r.Context, r.TenantID, r.ResourceID, string(r.Context.Request.Action), string(p.config.ResourceType), p.config.PolicyVersion); err != nil {
		return nil, err
	}
	prepared := attributePreparation{
		SchemaVersion: r.SchemaVersion, Updates: r.Updates, Context: r.Context,
		TargetID: r.ResourceID, Defaults: r.Context.Request.Action == p.config.CreateAction,
	}
	return p.fields.prepareAttributes(ctx, prepared, time.Time{},
		func(ctx context.Context) error { return p.config.ValidateCanonicalResourceID(ctx, r.ResourceID) }, "resource_id")
}

// Project returns only schema-output-readable values admitted by current read
// policy and the exact registered redaction partition. It does not normalize or
// default persisted values, and never discloses secret/output-denied fields.
// The owner must independently fence current storage/session/lifecycle authority.
func (p *ResourceAttributeProcessor) Project(ctx context.Context, r ResourceAttributeProjectRequest) (out []AttributeUpdate, err error) {
	defer func() {
		if recover() != nil {
			out = nil
			err = UnavailableError{}
		}
	}()
	if p == nil || ctx == nil {
		return nil, InvalidInputError{Field: "attribute_context"}
	}
	if err := validateQueryContext(r.Context, r.TenantID, r.ResourceID, string(p.config.ReadAction), string(p.config.ResourceType), p.config.PolicyVersion); err != nil {
		return nil, err
	}
	if r.SchemaVersion != p.fields.schema.Version || len(r.Values) > 128 {
		return nil, InvalidInputError{Field: "attribute_updates"}
	}
	total := 0
	fields := make([]FieldName, 0, len(r.Values))
	values := make([]AttributeUpdate, 0, len(r.Values))
	for i, update := range r.Values {
		field, ok := p.fields.field(update.Name)
		if !ok {
			return nil, InvalidInputError{Field: "attribute_updates"}
		}
		for _, old := range r.Values[:i] {
			if old.Name == update.Name {
				return nil, InvalidInputError{Field: "attribute_updates"}
			}
		}
		n, ok := attributeSize(update.Value, field.Kind)
		if !ok || n > attributeBudget-total {
			return nil, InvalidInputError{Field: "attribute_value"}
		}
		total += n
		if readable(field.OutputPermission) && field.Sensitivity != SensitivitySecret {
			fields = append(fields, FieldName{update.Name})
			values = append(values, AttributeUpdate{Name: update.Name, Value: cloneAttribute(update.Value)})
		}
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.MaximumDuration)
	defer cancel()
	if err := readContextError(ctx); err != nil {
		return nil, err
	}
	if err := p.config.ValidateCanonicalResourceID(ctx, r.ResourceID); err != nil {
		if err := readContextError(ctx); err != nil {
			return nil, err
		}
		return nil, InvalidInputError{Field: "resource_id"}
	}
	if err := readContextError(ctx); err != nil {
		return nil, err
	}
	now := p.config.Clock.Now()
	if now.IsZero() {
		return nil, UnavailableError{}
	}
	dc := r.Context.Clone()
	dc.Request.Environment.Time = now.UTC()
	if dc.Request.Resource.Attributes == nil {
		dc.Request.Resource.Attributes = make(authorization.Attributes)
	}
	for _, key := range []authorization.AttributeName{"identity.field", "identity.field.write_class", "identity.field.sensitivity", "identity.fields.first", "identity.fields.second"} {
		delete(dc.Request.Resource.Attributes, key)
	}
	dc.Request.Resource.Attributes["identity.schema.id"] = authorization.StringValue(p.fields.schema.ID)
	dc.Request.Resource.Attributes["identity.schema.version"] = authorization.IntValue(int64(p.fields.schema.Version))
	if err := p.fields.allow(ctx, dc); err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	decision, err := p.redact(ctx, RedactionPolicyInput{TenantID: r.TenantID, ViewerID: ActorID(dc.Request.Subject.ID), Resource: RedactionResource{Kind: string(p.config.ResourceType), ID: r.ResourceID}, Fields: slices.Clone(fields), OperationID: string(p.config.ReadAction), PolicyVersion: p.config.PolicyVersion, Deadline: deadline.UTC()})
	if err := readContextError(ctx); err != nil {
		return nil, err
	}
	if err != nil || decision.PolicyID != p.config.PolicyID || decision.PolicyVersion != p.config.PolicyVersion || !slices.Contains(p.config.RedactionReasons, decision.Reason) || len(decision.VisibleFields)+len(decision.RedactedFields) != len(fields) {
		return nil, ForbiddenError{}
	}
	seen := make(map[FieldName]bool, len(fields))
	for _, group := range [][]FieldName{decision.VisibleFields, decision.RedactedFields} {
		for _, field := range group {
			if seen[field] || !slices.Contains(fields, field) {
				return nil, ForbiddenError{}
			}
			seen[field] = true
		}
	}
	for _, value := range values {
		if slices.Contains(decision.VisibleFields, FieldName{value.Name}) {
			out = append(out, value)
		}
	}
	if err := readContextError(ctx); err != nil {
		return nil, err
	}
	return out, nil
}
