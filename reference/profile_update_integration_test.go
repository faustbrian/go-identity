//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestReferencePostgresProfileUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, profileUpdateHTTP: true})
}

type referenceProfileUpdatePolicy struct{ base authorization.Service }

func (p referenceProfileUpdatePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if c.PolicyRevision == 9 && string(c.Request.Tenant) == otpTenant && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID != "" && c.Request.Action == "identity.profile.update" && c.Request.Resource.Type == "identity.user" && string(c.Request.Resource.ID) == string(c.Request.Subject.ID) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return p.base.Decide(ctx, c)
}

func TestReferenceProfileUpdatePolicyAllowsOnlyCurrentSubject(t *testing.T) {
	policy := referenceProfileUpdatePolicy{base: referenceRegistrationPolicy{}}
	current := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "current-user"},
		Action: "identity.profile.update", Resource: authorization.Resource{Type: "identity.user", ID: "current-user"},
	}}
	allowed, err := policy.Decide(t.Context(), current)
	if err != nil || allowed.Outcome != authorization.Allow || allowed.Revision != 9 {
		t.Fatal("selected current-subject profile policy denied")
	}
	for _, change := range []func(*authorization.DecisionContext){
		func(c *authorization.DecisionContext) { c.Request.Tenant = "other-tenant" },
		func(c *authorization.DecisionContext) { c.Request.Resource.ID = "other-user" },
		func(c *authorization.DecisionContext) { c.Request.Subject.Kind = authorization.SubjectServiceAccount },
		func(c *authorization.DecisionContext) { c.Request.Action = "identity.user.update-admin" },
		func(c *authorization.DecisionContext) { c.PolicyRevision = 8 },
	} {
		other := current.Clone()
		change(&other)
		denied, err := policy.Decide(t.Context(), other)
		if err != nil || denied.Outcome != authorization.Deny {
			t.Fatal("profile fixture authorized a foreign or privileged caller")
		}
	}
}

func configureReferenceProfileUpdate(c *reference.StoreConfiguration) {
	q := c.OTP.RequestKeys.Policy
	fields := identity.UserCreationConfig{Query: identity.UserQueryConfig{PolicyID: "reference-profile", PolicyVersion: q.PolicyVersion, Clock: q.Clock, MaximumDuration: c.OTP.Timeout, RedactionReasons: []identity.PolicyReason{"profile-visible"}, ValidateCanonicalUserID: func(ctx context.Context, id identity.UserID) error {
		_, err := identity.ParseSubjectID(string(id))
		return err
	}}, Schema: c.PasswordSignup.Native.FieldSchema, Normalize: func(ctx context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
		return v, ctx.Err()
	}, ValidateValue: func(ctx context.Context, _ identity.FieldPolicy, _ identity.AttributeValue) error { return ctx.Err() }}
	for i := range fields.Schema.Fields {
		fields.Schema.Fields[i].WriteAuthorization = identity.FieldWriteSelf
	}
	// Registration and updates select the same immutable field schema.
	c.PasswordSignup.Native.FieldSchema = fields.Schema
	c.HTTPProfileUpdate = &reference.HTTPProfileUpdateConfiguration{Profile: identity.ProfileConfig{Fields: fields, AllowedImageOrigins: []string{"https://images.example.test"}}, Redact: func(ctx context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{PolicyID: "reference-profile", PolicyVersion: q.PolicyVersion, Reason: "profile-visible", VisibleFields: in.Fields}, ctx.Err()
	}}
}

func proveReferenceProfileUpdate(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, user identity.UserID, c reference.StoreConfiguration, deps reference.ReferenceDependencies, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
	t.Helper()
	selected := c.HTTPProfileUpdate
	fields := selected.Profile.Fields
	domain, err := kernel.NewRepository(deps.PostgreSQL, kernel.Config{MaximumDuration: fields.Query.MaximumDuration, AttributeSchemas: []identity.AttributeSchema{fields.Schema}, ProfileSchema: kernel.ProfileSchemaRef{ID: fields.Schema.ID, Version: fields.Schema.Version}})
	if err != nil {
		t.Fatal(err)
	}
	read := func() identity.ProfileRecord {
		t.Helper()
		p, e := domain.GetProfile(ctx, identity.ProfileQuery{TenantID: otpTenant, UserID: user})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	initial := read()
	otherCookies, otherCSRF := fresh()
	if otherCSRF == csrf || !readSession(otherCookies) || !readSession(cookies) {
		t.Fatal("independent active sessions and synchronizers unavailable")
	}
	key, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"expectedVersion":"%d","name":"Updated profile","image":"https://images.example.test/avatar.png","additionalFields":[{"name":"display_tag","kind":"string","value":"updated"}]}`, initial.User.Version)
	type result struct {
		User                sessionhttp.ProfileView `json:"user"`
		InvalidationVersion uint64                  `json:"invalidationVersion,string"`
		Error               string                  `json:"error"`
	}
	invoke := func(payload string, key identity.CommandID, proof string, signedIn bool) (int, result) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/profile/update", strings.NewReader(payload))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", string(key))
		req.Header.Set("X-CSRF-Token", proof)
		if signedIn {
			for _, cookie := range cookies {
				req.AddCookie(cookie)
			}
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		var out result
		if e = json.NewDecoder(res.Body).Decode(&out); e != nil {
			t.Fatal(e)
		}
		if res.Header.Get("Cache-Control") != "no-store" || len(res.Cookies()) != 0 {
			t.Fatal("profile update emitted credentials or cacheable data")
		}
		return res.StatusCode, out
	}
	for _, denial := range []struct {
		name, proof string
		signedIn    bool
	}{{"signed-out", csrf, false}, {"wrong-csrf", strings.Repeat("A", 43), true}, {"other-session-csrf", otherCSRF, true}} {
		status, out := invoke(body, key, denial.proof, denial.signedIn)
		if status != 403 || out.Error != "denied" || !reflect.DeepEqual(read(), initial) {
			t.Fatalf("%s did not deny without a write: %d %s", denial.name, status, out.Error)
		}
	}
	status, out := invoke(body, key, csrf, true)
	if status != 200 || out.User.ID != user || out.User.Name != "Updated profile" || out.User.Image != "https://images.example.test/avatar.png" || out.InvalidationVersion != initial.User.Version+1 || len(out.User.AdditionalFields) != 1 || string(out.User.AdditionalFields[0].Value) != `"updated"` {
		t.Fatalf("profile update failed: %d %s", status, out.Error)
	}
	status, replay := invoke(body, key, csrf, true)
	if status != 200 || replay.InvalidationVersion != out.InvalidationVersion || read().User.Version != out.InvalidationVersion {
		t.Fatalf("keyed retry applied twice: %d %s", status, replay.Error)
	}
	staleKey, _ := identity.NewCommandID()
	status, stale := invoke(body, staleKey, csrf, true)
	if status != 409 || stale.Error != "conflict" || read().User.Version != out.InvalidationVersion {
		t.Fatalf("stale profile overwrote current state: %d %s", status, stale.Error)
	}
	changed := strings.Replace(body, "Updated profile", "Changed replay", 1)
	status, conflict := invoke(changed, key, csrf, true)
	if status != 409 || conflict.Error != "conflict" {
		t.Fatalf("same-key changed intent accepted: %d %s", status, conflict.Error)
	}
	privilegedKey, _ := identity.NewCommandID()
	privileged := fmt.Sprintf(`{"expectedVersion":"%d","name":"Rejected","email":"changed@example.test"}`, out.InvalidationVersion)
	status, denied := invoke(privileged, privilegedKey, csrf, true)
	if status != 400 || denied.Error != "invalid_request" || read().User.Version != out.InvalidationVersion {
		t.Fatal("privileged field changed profile")
	}

	// The native direct catalog operation uses the same durable authorization
	// fence as HTTPS, without an application-written UnitOfWork.
	query := c.OTP.RequestKeys.Policy
	coordinator := c.Session.Native.Execution.Coordinator
	coordinator.QueryPolicy, coordinator.AdmissionPolicy = &query, &query
	readerConfig := c.Session.Native.Validation
	readerConfig.Clock = c.Session.Native.Execution.Clock
	reader, e := sessionpg.NewSessionService(deps.PostgreSQL, sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: sessionpg.IdentifierAdmissionConfig(c.Session.Native.Execution.Profile), Validation: readerConfig})
	if e != nil {
		t.Fatal(e)
	}
	native, e := sessionpg.NewProfileUpdateService(deps.PostgreSQL, sessionpg.ProfileUpdateConfig{Sessions: reader, Session: c.Session.Native.Execution.Repository, Admission: sessionpg.IdentifierAdmissionConfig(c.Session.Native.Execution.Profile), CSRFKeys: c.Session.CSRFKeys, Profile: selected.Profile, Authorize: query.Authorization, Redact: selected.Redact, Coordinator: coordinator, AuditRetentionVersion: c.Session.Native.Execution.AuditRetentionVersion})
	if e != nil {
		t.Fatal(e)
	}
	var bearer string
	cookieAttributes, e := c.Session.Native.Cookie.DeletionAttributes()
	if e != nil {
		t.Fatal(e)
	}
	for _, cookie := range cookies {
		if cookie.Name == cookieAttributes.Name {
			bearer = cookie.Value
		}
	}
	token, e := session.ParseToken(bearer)
	if e != nil {
		t.Fatal(e)
	}
	credential, e := session.NewCredential(session.CredentialCookie, token)
	if e != nil {
		t.Fatal(e)
	}
	proof, e := session.ParseCSRFToken(csrf)
	if e != nil {
		t.Fatal(e)
	}
	directKey, _ := identity.NewCommandID()
	direct, e := native.ProfileUpdate(ctx, session.ProfileUpdateRequest{TenantID: otpTenant, Credential: credential, CSRF: proof, CommandID: directKey, ExpectedVersion: out.InvalidationVersion, Name: "Direct profile"})
	if e != nil || direct.CommitOutcome != identity.CommitOutcomeCommitted || direct.User.Name != "Direct profile" || direct.InvalidationVersion != out.InvalidationVersion+1 {
		t.Fatal("native direct profile update failed", e)
	}
	stable := read()
	if stable.Profile.Name != "Direct profile" || stable.Profile.Image != "https://images.example.test/avatar.png" || len(stable.Profile.AdditionalFields) != 1 || stable.Profile.AdditionalFields[0].Value.Scalar.String != "updated" {
		t.Fatal("native update lost unchanged image or additional fields")
	}
	proveReferenceClientMutationSignout(t, ctx, client, base, origin, cookies, csrf)
	if readSession(cookies) || !readSession(otherCookies) {
		t.Fatal("signout did not revoke only the original session")
	}
	staleBody := fmt.Sprintf(`{"expectedVersion":"%d","name":"Stale session write"}`, direct.InvalidationVersion)
	staleSessionKey, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	status, staleSession := invoke(staleBody, staleSessionKey, csrf, true)
	if status != 403 || staleSession.Error != "denied" || !reflect.DeepEqual(read(), stable) {
		t.Fatalf("revoked session changed stable profile: %d %s", status, staleSession.Error)
	}
	_, err = native.ProfileUpdate(ctx, session.ProfileUpdateRequest{TenantID: otpTenant, Credential: credential, CSRF: proof, CommandID: staleSessionKey, ExpectedVersion: direct.InvalidationVersion, Name: "Stale session write"})
	if err == nil || !reflect.DeepEqual(read(), stable) {
		t.Fatal("native direct update accepted revoked original session")
	}
}
