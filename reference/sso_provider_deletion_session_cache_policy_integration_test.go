//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
)

func TestReferenceSSOProviderDeletionSessionCacheSetupPolicy(t *testing.T) {
	policy := referenceSSOProviderDeletionSetupPolicy{sessionCache: true}
	for _, action := range []authorization.Action{
		"identity.sso.provider-deletion.session-cache-checkpoint",
		"identity.sso.provider-deletion.session-cache-checkpoint.recover",
		"identity.sso.provider-deletion.apply-session-cache-ack",
		"identity.sso.provider-deletion.apply-session-cache-ack.recover",
	} {
		for _, resource := range []authorization.Resource{
			{Type: "identity.request-admission", ID: authorization.ResourceID(action)},
			{Type: "identity.user", ID: "fixture-operator"},
		} {
			caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
				Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "fixture-operator"},
				Action: action, Resource: resource,
			}}
			decision, err := policy.Decide(t.Context(), caller)
			if err != nil || decision.Outcome != authorization.Allow || decision.Revision != 9 {
				t.Fatal("selected exact native cache action was denied", action, err)
			}
			if decision, err := (referenceSSOProviderDeletionSetupPolicy{}).Decide(t.Context(), caller); err != nil || decision.Outcome == authorization.Allow {
				t.Fatal("default/no-cache fixture gained a cache action", action, err)
			}
			for _, mutate := range []func(*authorization.DecisionContext){
				func(c *authorization.DecisionContext) { c.PolicyRevision = 8 },
				func(c *authorization.DecisionContext) { c.Request.Tenant = "foreign-tenant" },
				func(c *authorization.DecisionContext) { c.Request.Subject.Kind = authorization.SubjectServiceAccount },
				func(c *authorization.DecisionContext) { c.Request.Subject.ID = "" },
				func(c *authorization.DecisionContext) { c.Request.Resource.ID = "foreign-resource" },
				func(c *authorization.DecisionContext) { c.Request.Resource.Type = "organization" },
				func(c *authorization.DecisionContext) { c.Request.Action += ".unregistered" },
			} {
				wrong := caller.Clone()
				mutate(&wrong)
				if decision, err := policy.Decide(t.Context(), wrong); err != nil || decision.Outcome == authorization.Allow {
					t.Fatal("cache fixture widened native action scope", action, err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if decision, err := policy.Decide(ctx, caller); err == nil || decision.Outcome == authorization.Allow {
				t.Fatal("cancelled cache policy decision was allowed")
			}
		}
	}
}
