//go:build integration

package reference_test

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
)

type referenceAPIKeyDeleteExpiredPolicy struct {
	actor atomic.Pointer[identity.UserID]
}

func (p *referenceAPIKeyDeleteExpiredPolicy) Decide(ctx context.Context, in authorization.DecisionContext) (authorization.Decision, error) {
	r := in.Request
	if r.Action != "identity.apikey.delete-expired" {
		return (referenceAPIKeyPolicy{}).Decide(ctx, in)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if actor := p.actor.Load(); actor != nil && in.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser && string(r.Subject.ID) == string(*actor) {
		if r.Resource.Type == "api-key-expiry-batch" && r.Resource.ID == otpTenant ||
			r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action) ||
			r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(*actor) {
			outcome = authorization.Allow
		}
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func configureReferenceAPIKeyDeleteExpired(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	keyGraph := *c
	configureReferenceAPIKey(t, &keyGraph, origin)
	keys := *keyGraph.APIKey
	spec := keys.Configuration.Spec()
	spec.ID, spec.Algorithm, spec.State = "reference-legacy", apikey.AlgorithmLegacySHA256V1, apikey.ConfigurationVerifyOnly
	var err error
	keys.LegacyConfiguration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	keys.ValidateCanonicalKeyID = func(ctx context.Context, id apikey.KeyID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if id != "01ARZ3NDEKTSV4RRFFQ69G5FAV" && id != "01ARZ3NDEKTSV4RRFFQ69G5FAW" && id != "01ARZ3NDEKTSV4RRFFQ69G5FAX" {
			return apikey.ErrInvalid
		}
		return nil
	}
	c.HTTPAPIKeyDeleteExpired = &reference.HTTPAPIKeyDeleteExpiredConfiguration{
		Keys: keys, AdminNamespace: "reference-apikey-expiry-admin", AdminKey: [32]byte{194},
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if event.Operation != "identity.apikey.delete-expired" {
				t.Error("administrator quota attributed a denial to a different operation")
			}
			return ctx.Err()
		},
	}
}

func TestReferencePostgresAPIKeyDeleteExpiredHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, apiKeyDeleteExpiredHTTPS: true,
	}, true)
}
