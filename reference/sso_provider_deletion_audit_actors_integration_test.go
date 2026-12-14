//go:build integration

package reference_test

import (
	"context"
	"net/url"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	primitive "github.com/faustbrian/go-password/v2"
)

// prepareReferenceSSOProviderDeletionAuditActors uses the existing native
// registration/delivery/confirmation ports, then grants real organization roles
// before issuing each operator's independent native bearer. Operator bootstrap
// does not consume the separate public signup journey's HTTP IP budget or
// change its rate policy. No browser session is relabelled as a bearer.
func prepareReferenceSSOProviderDeletionAuditActors(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration,
	features reference.FeatureSet, workers reference.WorkerSet, origin string, messages <-chan string,
	org organization.ID, ownerAuth organization.Authentication,
) (auditAuth, applicationAuth organization.Authentication) {
	t.Helper()
	owner, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, ownerAuth)
	organizations, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	preauth, err := features.SignupPreAuth()
	if err != nil {
		t.Fatal(err)
	}
	signup, err := features.PasswordSignup()
	if err != nil {
		t.Fatal(err)
	}
	verification, err := features.RegistrationVerification()
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, c.HTTPPreAuth.Lifetime)
	if err != nil {
		t.Fatal(err)
	}
	register := func(profile string) identity.UserID {
		t.Helper()
		mailbox := profile + "@example.invalid"
		command := enterpriseCommand(t)
		prepared, err := preauth.Prepare(ctx, session.PreAuthPrepareInput{CommandID: command, TenantID: owner.TenantID,
			CorrelationID: profile + "-signup", Remember: remember})
		if err != nil {
			t.Fatal("prepare the audit operator's original native signup flow", err)
		}
		issued, err := preauth.Issue(ctx, prepared)
		if err != nil || issued.CommitOutcome != identity.CommitOutcomeCommitted {
			t.Fatal("issue the audit operator's original native signup flow", err)
		}
		flow, err := issued.Flow.Bindings()
		if err != nil || flow.Binding.Intent.Origin != origin || flow.Binding.Intent.CallbackURL != origin+"/confirm" {
			t.Fatal("native audit operator signup lost the original configured origin and callback", err)
		}
		flowToken, err := issued.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Destroy()
		caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.PasswordSignup.Native.RequestKeys.Policy.PolicyVersion),
			CorrelationID: profile + "-signup", Request: authorization.Request{Tenant: authorization.TenantID(owner.TenantID),
				Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(c.PasswordSignup.PreAuth.ActorID)},
				Action:  "identity.password.signup", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.signup"}}}
		// SignupRequest.Cookie is the native issuer's original pre-auth token
		// carrier, not a converted authenticated browser session credential.
		registered, err := signup.Signup(ctx, password.SignupRequest{TenantID: owner.TenantID, PreAuthID: flow.Binding.ID,
			Cookie: auth.NewBearerCredential(flowToken), Email: password.SignupAddressInput(mailbox), Password: secret,
			RememberPolicy: remember, Origin: flow.Binding.Intent.Origin, CallbackURL: flow.Binding.Intent.CallbackURL,
			Network: "127.0.0.1", Device: profile + "-signup", IdempotencyKey: enterpriseKey(t, "reference-"+profile+"-signup"), Caller: caller})
		if err != nil || registered.Validate() != nil || registered.Outcome != identity.CommitOutcomeCommitted ||
			!registered.VerificationRequired || registered.SubjectID != "" || registered.SessionID != "" {
			t.Fatal("native audit operator signup did not commit verification-only registration", err)
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal("deliver the actual audit operator verification", err)
		}
		var delivered string
		select {
		case delivered = <-messages:
		case <-ctx.Done():
			t.Fatal("audit operator's actual verification delivery is absent")
		}
		link, err := url.Parse(delivered)
		if err != nil || link.Scheme != "https" || link.Query().Get("token") == "" {
			t.Fatal("audit operator verification delivery did not contain its native proof")
		}
		proof, err := capability.ParseProof(link.Query().Get("token"), capability.DefaultLimits())
		if err != nil {
			t.Fatal("parse only the audit operator's actually delivered verification proof", err)
		}
		callback, err := url.Parse(flow.Binding.Intent.CallbackURL)
		if err != nil {
			t.Fatal(err)
		}
		confirmationCaller := caller.Clone()
		confirmationCaller.CorrelationID = profile + "-confirm"
		confirmationCaller.Request.Action = "identity.email.verification-confirm"
		confirmationCaller.Request.Resource = authorization.Resource{Type: "identity.user"}
		confirmed, err := verification.VerificationConfirm(ctx, email.VerificationConfirmRequest{TenantID: owner.TenantID,
			CommandID: enterpriseCommand(t), Token: proof, Callback: *callback, Caller: confirmationCaller, Network: "127.0.0.1"})
		if err != nil || confirmed.Validate() != nil || confirmed.Replayed || confirmed.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("the actually delivered original verification did not commit this distinct operator's address", err)
		}
		address, err := confirmed.Address.Bindings()
		value, _, included := confirmed.Address.Values()
		if err != nil || address.TenantID != owner.TenantID || address.UserID == "" || address.IdentifierID == "" ||
			address.Kind != identity.IdentifierEmail || !address.Verified || !included || value != mailbox {
			t.Fatal("native verification did not disclose this actual operator's own verified address", err)
		}
		return address.UserID
	}
	operators := [2]struct {
		profile        string
		user           identity.UserID
		authentication organization.Authentication
		session        string
	}{
		{profile: "provider-deletion-audit-admin"},
		{profile: "provider-deletion-application-admin"},
	}
	for i := range operators {
		operator := &operators[i]
		operator.user = register(operator.profile)
		if operator.user == owner.UserID || i > 0 && operator.user == operators[0].user {
			t.Fatal("audit operators must be newly registered users distinct from each other and the deleting owner")
		}
		current, err := organizations.Get(ctx, organization.ReadRequest{Authentication: ownerAuth, OrganizationID: org,
			CorrelationID: operator.profile + "-membership-current"})
		if err != nil || current.Organization.ID != org || current.Actor.UserID != owner.UserID || !current.Actor.Active || current.Actor.Role != organization.RoleOwner {
			t.Fatal("only the genuine current organization owner may grant audit administrator membership", err)
		}
		added, err := organizations.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: ownerAuth,
			IdempotencyKey: enterpriseKey(t, operator.profile+"-member"), OrganizationID: org, UserID: operator.user,
			Role: organization.RoleAdministrator, OrganizationVersion: current.Organization.Version,
			CorrelationID: operator.profile + "-member"}, "127.0.0.1")
		if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted || added.OrganizationID != org || added.MemberID != operator.user {
			t.Fatal("native organization owner did not commit the distinct operator's real administrator grant", err)
		}
	}
	members, err := organizations.ListMembers(ctx, organization.ReadRequest{Authentication: ownerAuth, OrganizationID: org, Limit: 100,
		CorrelationID: "provider-deletion-audit-operators"})
	if err != nil || members.NextCursor != "" {
		t.Fatal("read the real bounded organization administrator grants", err)
	}
	for _, operator := range operators {
		found := false
		for _, member := range members.Members {
			if member.UserID == operator.user && member.OrganizationID == org && member.TenantID == owner.TenantID && member.Active && member.Role == organization.RoleAdministrator {
				found = true
			}
		}
		if !found {
			t.Fatal("operator is not an actual active administrator of the original organization")
		}
	}
	// Both grants are complete before either session is issued, so no earlier
	// authorization snapshot is promoted or relabelled after membership changes.
	signin := referenceEnforcementAdminFixture{configuration: c, owner: owner.UserID}
	for i := range operators {
		operator := &operators[i]
		issued, err := signin.enforcementNativeBearerSignin(t, ctx, f, features, identifier.Input(operator.profile+"@example.invalid"), operator.profile+"-after-grant", nil)
		bound, bindingErr := issued.Issuance.Session.Bindings()
		if err != nil || issued.State != proofauth.SignInStateAuthenticated || issued.Transport != password.BearerSignin ||
			issued.Issuance.CommitOutcome != identity.CommitOutcomeCommitted || bindingErr != nil || bound.UserID != operator.user ||
			bound.TenantID != owner.TenantID || bound.SessionID == owner.SessionID || issued.Issuance.Session.CSRFState() != (session.CSRFState{}) {
			t.Fatal("fresh native bearer signin did not authenticate the granted operator's own user and transport", err, bindingErr)
		}
		wire, err := issued.Issuance.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		operator.authentication = organization.Authentication{TenantID: bound.TenantID, Bearer: auth.NewBearerCredential(wire)}
		operator.session = bound.SessionID
		current, _ := referenceSSOProviderDeletionAuditOperator(t, ctx, features, operator.authentication)
		if current.UserID != operator.user || current.SessionID != operator.session {
			t.Fatal("native reader did not retain the independently issued operator bearer")
		}
	}
	if operators[0].session == operators[1].session {
		t.Fatal("distinct audit and application users shared one issued session")
	}
	return operators[0].authentication, operators[1].authentication
}
