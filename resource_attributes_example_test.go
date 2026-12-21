package identity_test

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity"
)

type resourceFieldsExampleClock struct{}

func (resourceFieldsExampleClock) Now() time.Time {
	return time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
}

// Real compositions supply current resource policy. This example admits only
// its exact synthetic resource, actor and selected operations.
type resourceFieldsExamplePolicy struct{}

func (resourceFieldsExamplePolicy) Decide(_ context.Context, r authorization.Request) (authorization.Decision, error) {
	outcome := authorization.Deny
	selected := r.Action == "identity.organization.create" || r.Action == "identity.organization.get"
	if selected && r.Tenant == "tenant-a" && r.Subject.ID == "actor-a" && r.Resource.Type == "organization" && r.Resource.ID == "organization-a" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func ExampleResourceAttributeProcessor() {
	authorize, _ := authorization.NewDecisionService(resourceFieldsExamplePolicy{})
	schema := identity.AttributeSchema{ID: "organization-profile", Version: 1, Fields: []identity.FieldPolicy{{
		Name: "label", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar,
		Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite,
		OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator,
		Sensitivity: identity.SensitivityPublic, MigrationVersion: 1,
	}}}
	config := identity.ResourceAttributeProcessorConfig{
		ResourceType: "organization", CreateAction: "identity.organization.create",
		UpdateAction: "identity.organization.update", ReadAction: "identity.organization.get",
		Clock: resourceFieldsExampleClock{}, MaximumDuration: time.Second,
		PolicyID: "organization-fields", PolicyVersion: 1, RedactionReasons: []identity.PolicyReason{"public-metadata"},
		ValidateCanonicalResourceID: func(_ context.Context, id string) error {
			if id != "organization-a" {
				return identity.InvalidInputError{Field: "resource_id"}
			}
			return nil
		},
		ValidateValue: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
	}
	processor, err := identity.NewResourceAttributeProcessor(schema, authorize,
		func(_ context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
			return value, nil
		},
		func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "organization-fields", PolicyVersion: 1, Reason: "public-metadata"}, nil
		}, config)
	if err != nil {
		panic(err)
	}
	// Trusted authenticated owner composition supplies this context; clients
	// cannot submit it or construct authority from the returned field metadata.
	dc := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Tenant: "tenant-a", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "actor-a"},
		Resource: authorization.Resource{Type: "organization", ID: "organization-a"}, Action: "identity.organization.create",
	}}
	values, err := processor.Prepare(context.Background(), identity.ResourceAttributePrepareRequest{
		TenantID: "tenant-a", ResourceID: "organization-a", SchemaVersion: 1, Context: dc,
		Updates: []identity.AttributeUpdate{{Name: "label", Value: identity.AttributeValue{
			Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Engineering"},
		}}},
	})
	if err != nil {
		panic(err)
	}
	// The native owner must atomically commit and version-fence these values.
	// This walkthrough exercises preparation/output, not persistence.
	dc.Request.Action = "identity.organization.get"
	visible, err := processor.Project(context.Background(), identity.ResourceAttributeProjectRequest{
		TenantID: "tenant-a", ResourceID: "organization-a", SchemaVersion: 1, Values: values, Context: dc,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(visible[0].Name, visible[0].Value.Scalar.String)
	// Output: label Engineering
}
