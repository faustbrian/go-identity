package identity

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
)

type resourceAttributeAuthorizer struct {
	requests   []authorization.Request
	deny       string
	denyAction authorization.Action
}

func (a *resourceAttributeAuthorizer) Decide(_ context.Context, r authorization.Request) (authorization.Decision, error) {
	a.requests = append(a.requests, r)
	outcome := authorization.Allow
	if value, ok := r.Resource.Attributes["identity.field"].String(); ok && value == a.deny || a.denyAction != "" && r.Action == a.denyAction {
		outcome = authorization.Deny
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func resourceAttributeFixture(t *testing.T) (*ResourceAttributeProcessor, ResourceAttributePrepareRequest, *resourceAttributeAuthorizer) {
	t.Helper()
	fields := []FieldPolicy{attributeField("label", AttributeString), attributeField("enabled", AttributeBool), attributeField("tags", AttributeStringList), attributeField("private_note", AttributeString)}
	for i := range fields {
		fields[i].WriteAuthorization = FieldWriteAdministrator
	}
	fields[2].Cardinality = CardinalityList
	fields[2].Default = AttributeValue{Kind: AttributeStringList, List: []AttributeScalar{{Kind: AttributeString, String: "default"}}}
	authorizer := &resourceAttributeAuthorizer{}
	authorize, err := authorization.NewDecisionService(authorizer)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewResourceAttributeProcessor(AttributeSchema{ID: "organization-profile", Version: 1, Fields: fields}, authorize,
		func(_ context.Context, _ NormalizationPolicy, value AttributeScalar) (AttributeScalar, error) {
			return value, nil
		},
		func(_ context.Context, in RedactionPolicyInput) (RedactionPolicyDecision, error) {
			d := RedactionPolicyDecision{PolicyID: "organization-fields", PolicyVersion: 1, Reason: "selected"}
			for _, field := range in.Fields {
				if field.Value == "private_note" {
					d.RedactedFields = append(d.RedactedFields, field)
				} else {
					d.VisibleFields = append(d.VisibleFields, field)
				}
			}
			return d, nil
		}, ResourceAttributeProcessorConfig{Clock: queryClock{}, MaximumDuration: time.Second, PolicyID: "organization-fields", PolicyVersion: 1,
			ResourceType: "organization", CreateAction: "identity.organization.create", UpdateAction: "identity.organization.update", ReadAction: "identity.organization.get",
			RedactionReasons: []PolicyReason{"selected"}, ValidateCanonicalResourceID: func(context.Context, string) error { return nil }, ValidateValue: func(context.Context, FieldPolicy, AttributeValue) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	r := ResourceAttributePrepareRequest{TenantID: "tenant-a", ResourceID: "organization-a", SchemaVersion: 1, Context: authorization.DecisionContext{
		PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "actor-a"}, Tenant: "tenant-a", Action: "identity.organization.create", Resource: authorization.Resource{Type: "organization", ID: "organization-a"}}}}
	return p, r, authorizer
}

func TestResourceAttributesPrepareAndProjectActualResource(t *testing.T) {
	p, r, a := resourceAttributeFixture(t)
	r.Updates = []AttributeUpdate{{Name: "label", Value: attributeString("ordinary")}, {Name: "enabled", Value: AttributeValue{Kind: AttributeBool, Scalar: AttributeScalar{Kind: AttributeBool}}}, {Name: "private_note", Value: attributeString("internal")}}
	values, err := p.Prepare(t.Context(), r)
	if err != nil || len(values) != 4 || values[1].Value.Scalar.Bool || values[2].Value.List[0].String != "default" {
		t.Fatalf("resource preparation: %v %v", values, err)
	}
	read := ResourceAttributeProjectRequest{TenantID: r.TenantID, ResourceID: r.ResourceID, SchemaVersion: 1, Values: values, Context: r.Context.Clone()}
	read.Context.Request.Action = "identity.organization.get"
	projected, err := p.Project(t.Context(), read)
	if err != nil || len(projected) != 3 || projected[0].Value.Scalar.String != "ordinary" {
		t.Fatalf("resource projection: %v %v", projected, err)
	}
	projected[2].Value.List[0].String = "changed"
	if values[2].Value.List[0].String != "default" {
		t.Fatal("projected list aliases stored values")
	}
	for _, q := range a.requests {
		if q.Resource.Type != "organization" || q.Resource.ID != "organization-a" || q.Subject.ID != "actor-a" || q.Tenant != "tenant-a" {
			t.Fatalf("changed resource/actor scope: %v", q)
		}
	}
	r.Context.Request.Action = "identity.organization.update"
	r.Updates = []AttributeUpdate{{Name: "label", Value: attributeString("")}}
	got, err := p.Prepare(t.Context(), r)
	if err != nil || len(got) != 1 || got[0].Value.Scalar.String != "" {
		t.Fatalf("update defaulted omitted values or lost empty presence: %v %v", got, err)
	}
}

func TestResourceAttributesRejectWrongScopeAndMalformedValues(t *testing.T) {
	for name, modify := range map[string]func(*ResourceAttributePrepareRequest){
		"tenant":        func(r *ResourceAttributePrepareRequest) { r.TenantID = "other" },
		"resource":      func(r *ResourceAttributePrepareRequest) { r.ResourceID = "other" },
		"resource-kind": func(r *ResourceAttributePrepareRequest) { r.Context.Request.Resource.Type = "identity.user" },
		"action":        func(r *ResourceAttributePrepareRequest) { r.Context.Request.Action = "identity.user.create" },
		"schema":        func(r *ResourceAttributePrepareRequest) { r.SchemaVersion = 2 },
		"unknown":       func(r *ResourceAttributePrepareRequest) { r.Updates[0].Name = "unknown" },
		"duplicate":     func(r *ResourceAttributePrepareRequest) { r.Updates = append(r.Updates, r.Updates[0]) },
		"oversized":     func(r *ResourceAttributePrepareRequest) { r.Updates[0].Value.Scalar.String = strings.Repeat("a", 4097) },
		"mixed":         func(r *ResourceAttributePrepareRequest) { r.Updates[0].Value.Scalar.Bool = true },
	} {
		t.Run(name, func(t *testing.T) {
			p, r, _ := resourceAttributeFixture(t)
			r.Updates = []AttributeUpdate{{Name: "label", Value: attributeString("ordinary")}}
			modify(&r)
			got, err := p.Prepare(t.Context(), r)
			if err == nil || got != nil {
				t.Fatalf("invalid resource request returned values: %v %v", got, err)
			}
		})
	}
}

func TestResourceAttributesKeepFieldDenialAndRedactionAtomic(t *testing.T) {
	p, r, a := resourceAttributeFixture(t)
	a.deny = "label"
	r.Updates = []AttributeUpdate{{Name: "label", Value: attributeString("ordinary")}}
	if got, err := p.Prepare(t.Context(), r); err == nil || got != nil {
		t.Fatal("field denial returned partial prepared values")
	}
	a.deny = ""
	values, err := p.Prepare(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	q := ResourceAttributeProjectRequest{TenantID: r.TenantID, ResourceID: r.ResourceID, SchemaVersion: 1, Values: values, Context: r.Context.Clone()}
	q.Context.Request.Action = "identity.organization.get"
	p.redact = func(context.Context, RedactionPolicyInput) (RedactionPolicyDecision, error) {
		return RedactionPolicyDecision{VisibleFields: []FieldName{{Value: "label"}, {Value: "label"}}, PolicyID: "organization-fields", PolicyVersion: 1, Reason: "selected"}, nil
	}
	if got, err := p.Project(t.Context(), q); err == nil || got != nil {
		t.Fatal("malformed redaction returned partial output")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := p.Prepare(ctx, r); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v %v", got, err)
	}
}

func TestResourceAttributesDoNotBroadenUserProcessor(t *testing.T) {
	p, r := attributeFixture(t, attributeField("label", AttributeString))
	r.Context.Request.Action = "identity.organization.create"
	r.Context.Request.Resource.Type = "organization"
	if got, err := p.Prepare(t.Context(), r); err == nil || !reflect.DeepEqual(got, []AttributeUpdate(nil)) {
		t.Fatal("existing user processor accepted organization authority")
	}
}

func TestResourceAttributesRejectInvalidConfiguration(t *testing.T) {
	for name, modify := range map[string]func(*ResourceAttributeProcessorConfig, *AttributeSchema){
		"resource":    func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.ResourceType = "" },
		"user-owner":  func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.ResourceType = "identity.user" },
		"actions":     func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.UpdateAction = c.CreateAction },
		"read-action": func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.ReadAction = "" },
		"self": func(_ *ResourceAttributeProcessorConfig, s *AttributeSchema) {
			s.Fields[0].WriteAuthorization = FieldWriteSelf
		},
		"clock":      func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.Clock = nil },
		"canonical":  func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.ValidateCanonicalResourceID = nil },
		"validation": func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.ValidateValue = nil },
		"redaction":  func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.RedactionReasons = nil },
		"policy":     func(c *ResourceAttributeProcessorConfig, _ *AttributeSchema) { c.PolicyVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			p, _, _ := resourceAttributeFixture(t)
			schema := p.fields.schema
			schema.Fields = slices.Clone(schema.Fields)
			config := p.config
			modify(&config, &schema)
			got, err := NewResourceAttributeProcessor(schema, p.fields.authorize, p.fields.normalize, p.redact, config)
			if got != nil || err == nil {
				t.Fatal("invalid resource field composition admitted")
			}
		})
	}
}

func TestResourceAttributesInputAndOutputPermissionAreIndependent(t *testing.T) {
	p, r, _ := resourceAttributeFixture(t)
	schema := p.fields.schema
	schema.Fields = slices.Clone(schema.Fields)
	schema.Fields[0].InputPermission = FieldDenied
	schema.Fields[0].OutputPermission = FieldDenied
	schema.Fields[0].Sensitivity = SensitivitySecret
	selected, err := NewResourceAttributeProcessor(schema, p.fields.authorize, p.fields.normalize, p.redact, p.config)
	if err != nil {
		t.Fatal(err)
	}
	values := []AttributeUpdate{{Name: "label", Value: attributeString("synthetic-private-metadata")}}
	r.Updates = values
	if got, err := selected.Prepare(t.Context(), r); err == nil || got != nil {
		t.Fatal("explicit input-denied field was admitted")
	}
	q := ResourceAttributeProjectRequest{TenantID: r.TenantID, ResourceID: r.ResourceID, SchemaVersion: 1, Values: values, Context: r.Context.Clone()}
	q.Context.Request.Action = "identity.organization.get"
	got, err := selected.Project(t.Context(), q)
	if err != nil || len(got) != 0 {
		t.Fatal("secret/output-denied field entered projection")
	}
	q.Context.Request.Resource.ID = "other"
	if got, err := selected.Project(t.Context(), q); err == nil || got != nil {
		t.Fatal("foreign resource projected")
	}
}

func TestResourceAttributesSnapshotSchemaAndFailClosedOnCallbacks(t *testing.T) {
	p, r, _ := resourceAttributeFixture(t)
	schema := p.fields.schema
	config := p.config
	selected, err := NewResourceAttributeProcessor(schema, p.fields.authorize, p.fields.normalize, p.redact, config)
	if err != nil {
		t.Fatal(err)
	}
	schema.Fields[2].Default.List[0].String = "mutated"
	config.RedactionReasons[0] = "mutated"
	got, err := selected.Prepare(t.Context(), r)
	if err != nil || len(got) != 1 || got[0].Value.List[0].String != "default" {
		t.Fatal("constructor retained mutable schema")
	}
	q := ResourceAttributeProjectRequest{TenantID: r.TenantID, ResourceID: r.ResourceID, SchemaVersion: 1, Values: got, Context: r.Context.Clone()}
	q.Context.Request.Action = "identity.organization.get"
	if values, err := selected.Project(t.Context(), q); err != nil || len(values) != 1 {
		t.Fatal("constructor retained mutable redaction reasons")
	}
	selected.config.ValidateCanonicalResourceID = func(context.Context, string) error { panic("synthetic callback failure") }
	if values, err := selected.Prepare(t.Context(), r); err == nil || values != nil {
		t.Fatal("preparation callback panic disclosed values")
	}
	if values, err := selected.Project(t.Context(), q); err == nil || values != nil {
		t.Fatal("projection callback panic disclosed values")
	}
}

func TestResourceAttributesProjectionRequiresExactReadAndValidStoredValues(t *testing.T) {
	for name, modify := range map[string]func(*ResourceAttributeProjectRequest){
		"tenant":    func(r *ResourceAttributeProjectRequest) { r.TenantID = "other" },
		"kind":      func(r *ResourceAttributeProjectRequest) { r.Context.Request.Resource.Type = "identity.user" },
		"action":    func(r *ResourceAttributeProjectRequest) { r.Context.Request.Action = "identity.organization.update" },
		"revision":  func(r *ResourceAttributeProjectRequest) { r.Context.PolicyRevision = 2 },
		"schema":    func(r *ResourceAttributeProjectRequest) { r.SchemaVersion = 2 },
		"unknown":   func(r *ResourceAttributeProjectRequest) { r.Values[0].Name = "unknown" },
		"duplicate": func(r *ResourceAttributeProjectRequest) { r.Values = append(r.Values, r.Values[0]) },
		"malformed": func(r *ResourceAttributeProjectRequest) { r.Values[0].Value.Scalar.Bool = true },
	} {
		t.Run(name, func(t *testing.T) {
			p, r, _ := resourceAttributeFixture(t)
			q := ResourceAttributeProjectRequest{TenantID: r.TenantID, ResourceID: r.ResourceID, SchemaVersion: 1, Context: r.Context.Clone(), Values: []AttributeUpdate{{Name: "label", Value: attributeString("ordinary")}}}
			q.Context.Request.Action = "identity.organization.get"
			modify(&q)
			if got, err := p.Project(t.Context(), q); err == nil || got != nil {
				t.Fatal("invalid current resource projection disclosed fields")
			}
		})
	}
	p, r, a := resourceAttributeFixture(t)
	q := ResourceAttributeProjectRequest{TenantID: r.TenantID, ResourceID: r.ResourceID, SchemaVersion: 1, Context: r.Context.Clone(), Values: []AttributeUpdate{{Name: "label", Value: attributeString("ordinary")}}}
	q.Context.Request.Action = "identity.organization.get"
	a.denyAction = "identity.organization.get"
	if got, err := p.Project(t.Context(), q); err == nil || got != nil {
		t.Fatal("read policy denial disclosed fields")
	}
	a.denyAction = ""
	p.redact = func(context.Context, RedactionPolicyInput) (RedactionPolicyDecision, error) {
		return RedactionPolicyDecision{}, errors.New("synthetic redaction failure")
	}
	if got, err := p.Project(t.Context(), q); err == nil || got != nil || strings.Contains(err.Error(), "synthetic") {
		t.Fatal("redaction failure disclosed fields or callback diagnostics")
	}
}

// Resource creation shares the user default rule: a server-applied default is
// value-validated but never enters the caller's field authorization or the
// identity.fields.* sets, so a policy denying that field cannot block an
// omitted default; a caller who writes the same field is still denied.
func TestResourceAttributesApplyDefaultsOutsideCallerFieldAuthorization(t *testing.T) {
	p, r, a := resourceAttributeFixture(t)
	a.deny = "tags"
	r.Updates = []AttributeUpdate{{Name: "label", Value: attributeString("ordinary")}}
	values, err := p.Prepare(t.Context(), r)
	if err != nil || len(values) != 2 || values[1].Name != "tags" || values[1].Value.List[0].String != "default" {
		t.Fatalf("denied-field default blocked resource creation: %v %v", values, err)
	}
	for _, q := range a.requests {
		if field, ok := q.Resource.Attributes["identity.field"].String(); ok && field != "label" {
			t.Fatal("server default reached field authorization", field)
		}
		for _, key := range []authorization.AttributeName{"identity.fields.first", "identity.fields.second"} {
			if names, ok := q.Resource.Attributes[key].StringSet(); ok && slices.Contains(names, "tags") {
				t.Fatal("server default is visible in", key)
			}
		}
	}
	r.Updates = append(r.Updates, AttributeUpdate{Name: "tags", Value: AttributeValue{Kind: AttributeStringList, List: []AttributeScalar{{Kind: AttributeString, String: "written"}}}})
	if _, err := p.Prepare(t.Context(), r); !errors.As(err, new(ForbiddenError)) {
		t.Fatal("caller-written denied field was not forbidden", err)
	}
}
