package postgres

import (
	"bytes"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func oneTapExplicitLinkIntent() OneTapExplicitLinkIntent {
	account := identity.Account{TenantID: "tenant-a", UserID: "member-a", ID: "onetap-link", Version: 1,
		Provider: "google", Issuer: "https://accounts.google.com", Subject: "selected-google-subject"}
	return OneTapExplicitLinkIntent{
		Change: identity.AccountLinkChange{
			Mode: identity.AccountLinkExplicit, Account: account, ExpectedUserVersion: 3, ExpectedSocialLinkVersion: 1, ExpectedCredentialVersion: 4,
			Method: &identity.LoginMethod{AccountID: account.ID, Usable: true, Credential: identity.CredentialRef{
				TenantID: account.TenantID, UserID: account.UserID, ID: "google-credential", Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 1}},
		},
		ActorCredential: CredentialAdmission{Credential: identity.CredentialRef{TenantID: account.TenantID, UserID: account.UserID,
			ID: "local-credential", Kind: identity.CredentialPassword, Owner: "identity/password", Version: 2},
			UserAuthorityVersion: 2, IdentifierAuthorityVersion: 3, CredentialAuthorityVersion: 4},
		ValidUntil: time.Unix(1900000010, 0).UTC(),
	}
}

func TestOneTapExplicitLinkIntentBindsProspectiveCredentialAndActor(t *testing.T) {
	original := oneTapExplicitLinkIntent()
	first, err := OneTapExplicitLinkField(original)
	if err != nil || first.Value.Kind != identity.FeatureBytes || len(first.Value.Bytes) != 32 {
		t.Fatal("One Tap link must freeze one digest-only field", err)
	}
	for name, change := range map[string]func(*OneTapExplicitLinkIntent){
		"provider":          func(i *OneTapExplicitLinkIntent) { i.Change.Account.Provider = "other-provider" },
		"provider subject":  func(i *OneTapExplicitLinkIntent) { i.Change.Account.Subject = "other-google-subject" },
		"new credential":    func(i *OneTapExplicitLinkIntent) { i.Change.Method.Credential.ID = "other-google-credential" },
		"actor predecessor": func(i *OneTapExplicitLinkIntent) { i.ActorCredential.Credential.Version++ },
		"actor epoch":       func(i *OneTapExplicitLinkIntent) { i.ActorCredential.IdentifierAuthorityVersion++ },
		"proof deadline":    func(i *OneTapExplicitLinkIntent) { i.ValidUntil = i.ValidUntil.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			modified := oneTapExplicitLinkIntent()
			change(&modified)
			next, err := OneTapExplicitLinkField(modified)
			if err != nil || first.Name != next.Name || bytes.Equal(first.Value.Bytes, next.Value.Bytes) {
				t.Fatal("security-relevant change did not change frozen link intent", err)
			}
		})
	}
	sso, err := SSOOIDCExplicitLinkField(enterpriseExplicitLinkIntent())
	if err != nil || sso.Name == first.Name {
		t.Fatal("One Tap and enterprise link intents share a field", err)
	}
}

func TestOneTapExplicitLinkAcceptsOnlyNewSocialCredentialForActor(t *testing.T) {
	for name, change := range map[string]func(*OneTapExplicitLinkIntent){
		"enterprise owner":   func(i *OneTapExplicitLinkIntent) { i.Change.Method.Credential.Owner = "sso" },
		"foreign credential": func(i *OneTapExplicitLinkIntent) { i.Change.Method.Credential.UserID = "member-b" },
		"foreign actor":      func(i *OneTapExplicitLinkIntent) { i.ActorCredential.Credential.UserID = "member-b" },
		"metadata only":      func(i *OneTapExplicitLinkIntent) { i.Change.Method = nil },
		"disabled method":    func(i *OneTapExplicitLinkIntent) { i.Change.Method.Usable = false },
		"implicit link":      func(i *OneTapExplicitLinkIntent) { i.Change.Mode = identity.AccountLinkImplicit },
		"stale record":       func(i *OneTapExplicitLinkIntent) { i.Change.ExpectedAccountVersion, i.Change.Account.Version = 7, 8 },
		"no subject":         func(i *OneTapExplicitLinkIntent) { i.Change.Account.Subject = "" },
		"unknown deadline":   func(i *OneTapExplicitLinkIntent) { i.ValidUntil = time.Time{} },
		"mismatched epoch":   func(i *OneTapExplicitLinkIntent) { i.ActorCredential.CredentialAuthorityVersion++ },
		"same credential":    func(i *OneTapExplicitLinkIntent) { i.Change.Method.Credential.ID = i.ActorCredential.Credential.ID },
	} {
		t.Run(name, func(t *testing.T) {
			intent := oneTapExplicitLinkIntent()
			change(&intent)
			if _, err := OneTapExplicitLinkField(intent); err == nil {
				t.Fatal("non-self or non-social link intent was accepted")
			}
		})
	}
}

func oneTapLinkCallbackBinding() identity.CommandBinding {
	op := OneTapLinkCallbackOperation()
	return identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", ActorID: "member-a", ActorKind: authorization.SubjectUser,
		UserID: "member-a", RecordID: "AgICAgICAgICAgICAgICAg", CorrelationID: "AwMDAwMDAwMDAwMDAwMDAw", OperationID: op.OperationID, SchemaID: op.SchemaID,
		SchemaVersion: op.SchemaVersion, PolicyID: "onetap-link", PolicyVersion: 1}
}

func TestOneTapLinkOperationsAreDistinctAuthenticatedSchemas(t *testing.T) {
	start, callback := OneTapLinkStartOperation(), OneTapLinkCallbackOperation()
	if start.OperationID != OneTapStartOperation().OperationID || start.SchemaID == OneTapStartOperation().SchemaID || start.SubjectRequirement == identity.FeatureSubjectAnonymousFlow {
		t.Fatal("link start must be a distinct, non-anonymous schema of the One Tap start")
	}
	if callback.OperationID != OneTapCallbackOperation().OperationID || callback.SchemaID == OneTapCallbackOperation().SchemaID || callback.SubjectRequirement != identity.FeatureSubjectUser {
		t.Fatal("link callback must be a distinct, authenticated schema of the One Tap callback")
	}
	if !featureContributorOwns(oneTapStartDescriptor(), start) || !featureContributorOwns(oneTapCallbackDescriptor(), callback) {
		t.Fatal("native One Tap owners cannot select their link schemas")
	}
	for _, foreign := range []ContributorDescriptor{ssoOIDCSigninDescriptor(), {Owner: "identity/oauth/postgres", ContractID: "identity.oauth.account-link", Version: 1}} {
		if featureContributorOwns(foreign, callback) || featureContributorOwns(foreign, start) {
			t.Fatal("another owner selected One Tap linking", foreign)
		}
	}
	b := oneTapLinkCallbackBinding()
	if !validOneTapLinkCallbackBinding(b) || !validProviderConsumptionBinding(b, callback) {
		t.Fatal("the user's own One Tap link callback is structurally invalid")
	}
	for name, change := range map[string]func(*identity.CommandBinding){
		"other user": func(b *identity.CommandBinding) { b.UserID = "member-b" },
		"service actor": func(b *identity.CommandBinding) {
			b.ActorKind, b.ActorID, b.UserID = authorization.SubjectServiceAccount, "svc", ""
		},
		"anonymous flow":   func(b *identity.CommandBinding) { b.AnonymousFlowID = b.RecordID },
		"record not flow":  func(b *identity.CommandBinding) { b.RecordID = "not-a-flow" },
		"no start":         func(b *identity.CommandBinding) { b.CorrelationID = "" },
		"start is command": func(b *identity.CommandBinding) { b.CorrelationID = string(b.CommandID) },
		"signin schema":    func(b *identity.CommandBinding) { b.SchemaID = OneTapCallbackOperation().SchemaID },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := oneTapLinkCallbackBinding()
			change(&candidate)
			if validOneTapLinkCallbackBinding(candidate) {
				t.Fatal("link callback admitted another user, actor or flow")
			}
		})
	}
	anonymous, _ := oneTapCallbackPlanFixture(t)
	if validOneTapLinkCallbackBinding(anonymous) || validOneTapCallbackBinding(b) {
		t.Fatal("anonymous and link callbacks admit each other's binding")
	}
}

func oneTapLinkCallbackPlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	_, p := oneTapCallbackPlanFixture(t)
	b := oneTapLinkCallbackBinding()
	p.Feature.Operation = OneTapLinkCallbackOperation()
	p.Lifecycle.EventType = "social_provider.account_linked.v1"
	p.Audits[0].EventType, p.Audits[0].RetentionClass = "identity.account.link", "standard"
	p.Capability.Purpose = oneTapLinkCallbackPurpose
	return b, p
}

func TestOneTapLinkCallbackRequiresItsOwnOneUsePlan(t *testing.T) {
	b, p := oneTapLinkCallbackPlanFixture(t)
	fingerprint := [32]byte{23}
	wire, err := encodeFeaturePlan(b, fingerprint, p)
	if err != nil {
		t.Fatal("One Tap link could not freeze its own callback capability", err)
	}
	got, err := decodeFeaturePlan(b, fingerprint, wire)
	if err != nil || got.Feature == nil || *got.Feature != *p.Feature || got.Capability == nil || *got.Capability != *p.Capability {
		t.Fatal("exact link schema or original capability was lost", err)
	}
	signin, _ := oneTapCallbackPlanFixture(t)
	if _, err := decodeFeaturePlan(signin, fingerprint, wire); err == nil {
		t.Fatal("anonymous One Tap sign-in accepted a link declaration")
	}
	for name, change := range map[string]func(*CommandPlan){
		"signin effect": func(p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"verify audit":  func(p *CommandPlan) { p.Audits[0].EventType = "identity.oauth.verify_one_tap" },
		"other proof":   func(p *CommandPlan) { p.Capability.Purpose = "identity.oauth.callback" },
		"signin grant":  func(p *CommandPlan) { p.Capability.Purpose = oneTapCallbackPurpose },
		"no proof": func(p *CommandPlan) {
			p.Capability = nil
			p.Contributors = p.Contributors[:len(p.Contributors)-1]
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, candidate := oneTapLinkCallbackPlanFixture(t)
			change(&candidate)
			if _, err := encodeFeaturePlan(b, fingerprint, candidate); err == nil {
				t.Fatal("One Tap link accepted another effect or proof")
			}
		})
	}
}

func oneTapLinkStartFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	_, original, final := oneTapStartPreparationFixture(t)
	op := OneTapLinkStartOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", ActorID: "member-a", ActorKind: authorization.SubjectUser,
		UserID: "member-a", RecordID: "AgICAgICAgICAgICAgICAg", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", OperationID: op.OperationID, SchemaID: op.SchemaID,
		SchemaVersion: op.SchemaVersion, PolicyID: "onetap-link", PolicyVersion: 1}
	for _, p := range []*CommandPlan{&original, &final} {
		p.Feature.Operation = op
	}
	final.CapabilityIssuance.Grants[0].Purpose = oneTapLinkCallbackPurpose
	return b, original, final
}

func TestOneTapLinkStartIssuesOnlyItsUserBoundFlowCapability(t *testing.T) {
	b, original, final := oneTapLinkStartFixture(t)
	if !validOneTapLinkStartBinding(b) || !validOneTapStartPlan(b, original) || !validOneTapStartPlan(b, final) {
		t.Fatal("the user's own One Tap link start is structurally invalid")
	}
	grant := final.CapabilityIssuance.Grants[0]
	issued := grant.ExpiresAt.Add(-5 * time.Minute)
	payload := capability.Payload{ID: grant.CapabilityID, Subject: string(b.UserID), Resource: b.RecordID, Tenant: string(b.TenantID),
		Operation: oneTapLinkCallbackPurpose, MaxUses: 1, IssuedAt: issued, NotBefore: issued, ExpiresAt: grant.ExpiresAt, CorrelationID: b.CorrelationID}
	if subject, err := oneTapStartGrantSubject(b, final, payload); err != nil || subject != string(b.UserID) {
		t.Fatal("link grant is not scoped to the signed-in user and flow", err)
	}
	payload.Subject = b.RecordID
	if _, err := oneTapStartGrantSubject(b, final, payload); err == nil {
		t.Fatal("link grant was scoped to an anonymous flow")
	}
	payload.Subject, payload.Operation = string(b.UserID), oneTapCallbackPurpose
	if _, err := oneTapStartGrantSubject(b, final, payload); err == nil {
		t.Fatal("link start issued a sign-in grant")
	}
	signin := final
	signin.CapabilityIssuance = &CapabilityIssuancePlan{}
	*signin.CapabilityIssuance = *final.CapabilityIssuance
	signin.CapabilityIssuance.Grants = append([]CapabilityPlan(nil), final.CapabilityIssuance.Grants...)
	signin.CapabilityIssuance.Grants[0].Purpose = oneTapCallbackPurpose
	if validOneTapStartPlan(b, signin) || validateIssuanceContributor(b, signin.CapabilityIssuance, nil) == nil {
		t.Fatal("link start admitted a sign-in grant purpose")
	}
	anonymousBinding, _, anonymousFinal := oneTapStartPreparationFixture(t)
	if validateIssuanceContributor(anonymousBinding, final.CapabilityIssuance, nil) == nil || validOneTapStartPlan(anonymousBinding, func() CommandPlan { p := anonymousFinal; p.CapabilityIssuance = final.CapabilityIssuance; return p }()) {
		t.Fatal("anonymous start admitted the link grant purpose")
	}
	anonymous, _, _ := oneTapStartPreparationFixture(t)
	if validOneTapStartPlan(anonymous, final) || validOneTapStartPlan(b, func() CommandPlan { _, o, _ := oneTapStartPreparationFixture(t); return o }()) {
		t.Fatal("anonymous and link start plans admit each other's binding")
	}
	for name, change := range map[string]func(*identity.CommandBinding){
		"service actor":     func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		"other actor":       func(b *identity.CommandBinding) { b.ActorID = "member-b" },
		"anonymous flow":    func(b *identity.CommandBinding) { b.AnonymousFlowID = b.RecordID },
		"record command":    func(b *identity.CommandBinding) { b.RecordID = string(b.CommandID) },
		"other correlation": func(b *identity.CommandBinding) { b.CorrelationID = "AwMDAwMDAwMDAwMDAwMDAw" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := b
			change(&candidate)
			if validOneTapLinkStartBinding(candidate) || validOneTapAnyStartBinding(candidate) {
				t.Fatal("link start admitted another actor or an anonymous flow")
			}
		})
	}
	if !oneTapStartClaim(claimRequest{purpose: oneTapStartPurpose, feature: &original.Feature.Operation}) {
		t.Fatal("link start lost the One Tap preparation profile")
	}
}

func TestOneTapSigninAndLinkGrantsAreNotInterchangeable(t *testing.T) {
	link, linkPlan := oneTapLinkCallbackPlanFixture(t)
	signin, signinPlan := oneTapCallbackPlanFixture(t)
	if validateCapabilityPlan(link, linkPlan.Capability) != nil || validateCapabilityPlan(signin, signinPlan.Capability) != nil {
		t.Fatal("each callback must accept its own grant purpose")
	}
	if validateCapabilityPlan(link, signinPlan.Capability) == nil {
		t.Fatal("a sign-in grant was consumable as a link")
	}
	if validateCapabilityPlan(signin, linkPlan.Capability) == nil {
		t.Fatal("a link grant was consumable as a sign-in")
	}
}
