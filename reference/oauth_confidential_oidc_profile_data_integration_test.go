//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauthpostgres "github.com/faustbrian/go-oauth-server/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestReferencePostgresManagedConfidentialOIDCProfileHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCProfile: true,
	})
}

func composeReferenceConfidentialOIDCProfile(c reference.StoreConfiguration, deps reference.ReferenceDependencies) (reference.StoreSet, error) {
	schema := c.PasswordSignup.Native.FieldSchema
	return reference.ComposeStoresWithOAuthConfidentialOIDCProfile(c, deps, oauthpostgres.ProfileUserInfoConfig{
		AttributeSchemas: []identity.AttributeSchema{schema}, ProfileSchema: kernel.ProfileSchemaRef{ID: schema.ID, Version: schema.Version},
	})
}

// The selected signup must already have committed this exact, profile-compatible
// FieldSchema through native registration. The graph's existing application
// policy must authorize this actual subject's profile reads and writes.
func updateReferenceOIDCDisplayName(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, tenant identity.TenantID, user identity.UserID, cookies []*http.Cookie, name string) identity.UserProfile {
	t.Helper()
	if c.PasswordSignup == nil || c.Session == nil || c.OTP == nil {
		t.Fatal("profile data requires the selected signup and authenticated session graph")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("selected native session reader unavailable", err)
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var wire string
	for _, cookie := range cookies {
		if cookie != nil && cookie.Name == attributes.Name {
			if wire != "" {
				t.Fatal("ambiguous original password session cookie")
			}
			wire = cookie.Value
		}
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal("original password session cookie unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
		t.Fatal("original password session is not currently authenticated", err)
	}
	bindings, err := observed.Session.Bindings()
	if err != nil || bindings.TenantID != tenant || bindings.UserID != user {
		t.Fatal("original password session does not belong to the selected profile subject", err)
	}

	schema := c.PasswordSignup.Native.FieldSchema
	domain, err := kernel.NewRepository(deps.PostgreSQL, kernel.Config{MaximumDuration: time.Second, AttributeSchemas: []identity.AttributeSchema{schema}, ProfileSchema: kernel.ProfileSchemaRef{ID: schema.ID, Version: schema.Version}})
	if err != nil {
		t.Fatal("selected signup schema is not profile-compatible", err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, lifecycle})
	if err != nil {
		t.Fatal(err)
	}
	query := c.OTP.RequestKeys.Policy
	configuration := c.PasswordSignup.Native.Coordinator
	configuration.QueryPolicy, configuration.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(deps.PostgreSQL, registry, configuration)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := kernel.NewProfileUnitOfWork(coordinator, domain, kernel.CreationUnitOfWorkConfig{RetentionPolicyVersion: c.Session.Native.Execution.AuditRetentionVersion})
	if err != nil {
		t.Fatal(err)
	}
	fields := identity.UserCreationConfig{
		Query: identity.UserQueryConfig{
			Clock: query.Clock, MaximumDuration: time.Second,
			PolicyID: "reference-oidc-profile", PolicyVersion: query.PolicyVersion,
			RedactionReasons: []identity.PolicyReason{"visible"},
			ValidateCanonicalUserID: func(ctx context.Context, id identity.UserID) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				_, err := identity.ParseSubjectID(string(id))
				return err
			},
		},
		Schema: schema,
		Normalize: func(ctx context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
			return value, ctx.Err()
		},
		ValidateValue: func(ctx context.Context, _ identity.FieldPolicy, _ identity.AttributeValue) error { return ctx.Err() },
	}
	service, err := identity.NewProfileService(domain, owner, query.Authorization, func(ctx context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{PolicyID: "reference-oidc-profile", PolicyVersion: query.PolicyVersion, Reason: "visible", VisibleFields: in.Fields}, ctx.Err()
	}, identity.ProfileConfig{AllowedImageOrigins: []string{"https://profile-images.example.test"}, Fields: fields})
	if err != nil {
		t.Fatal("native profile service unavailable", err)
	}
	caller := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(query.PolicyVersion),
		Request: authorization.Request{
			Tenant:   authorization.TenantID(tenant),
			Subject:  authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Action:   "identity.profile.get",
			Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
		},
	}
	before, err := service.ProfileGet(ctx, identity.ProfileGetRequest{TenantID: tenant, Context: caller})
	if err != nil {
		t.Fatal("selected signup's immutable native profile is not readable", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	caller.Request.Action = "identity.profile.update"
	updated, err := service.ProfileUpdate(ctx, identity.ProfileUpdateRequest{TenantID: tenant, Context: caller, CommandID: command, SchemaVersion: schema.Version, ExpectedVersion: before.Version, Name: name, CorrelationID: string(command)})
	if err != nil || updated.CommitOutcome != identity.CommitOutcomeCommitted || updated.User.Name != name || updated.User.Version != before.Version+1 {
		t.Fatal("native display-name update did not commit", err)
	}
	caller.Request.Action = "identity.profile.get"
	after, err := service.ProfileGet(ctx, identity.ProfileGetRequest{TenantID: tenant, Context: caller})
	if err != nil || after.User.Name != name || after.Version != updated.User.Version || after.User.Image != before.User.Image || !reflect.DeepEqual(after.User.AdditionalFields, before.User.AdditionalFields) {
		t.Fatal("current native profile differs from the name-only commitment", err)
	}
	return after.User
}
