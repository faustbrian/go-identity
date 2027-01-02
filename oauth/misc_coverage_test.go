package oauth_test

import (
	"context"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-identity/oauth"
)

// A provider-denied signin projects only the exact committed anonymous
// denial transition and the original error callback.
func TestDeniedSigninCallbackResultRequiresTheExactTransition(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "identity/oauth", OperationID: "identity.oauth.callback", SchemaID: "identity.oauth.callback.anonymous-denied-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	receipt := identity.CommandResult{Binding: identity.CommandBinding{CommandID: id, TenantID: "tenant", AnonymousFlowID: "original-flow", ActorID: "login", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, RecordID: "transaction", SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "login", PolicyVersion: 1, CorrelationID: string(id)}, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 1, AfterVersion: 2}}
	failure, err := oauth.NewValidatedCallbackURL("https://app.example/error", []string{"https://app.example/error"})
	if err != nil {
		t.Fatal(err)
	}
	denied, err := oauth.NewDeniedSigninCallbackResult(receipt, failure)
	if err != nil {
		t.Fatal("the exact denial transition was refused", err)
	}
	if redirect, ok := denied.Outcome.RedirectURI(); !ok || redirect.String() != "https://app.example/error" || !denied.Outcome.Denied() {
		t.Fatal("the denial did not redirect to the original error callback")
	}
	for name, change := range map[string]func(*identity.CommandResult){
		"not committed":  func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeUnknown },
		"no feature":     func(r *identity.CommandResult) { r.Feature = nil },
		"other versions": func(r *identity.CommandResult) { f := *r.Feature; f.AfterVersion = 3; r.Feature = &f },
	} {
		changed := receipt
		change(&changed)
		if _, err := oauth.NewDeniedSigninCallbackResult(changed, failure); err == nil {
			t.Fatal(name, "became a denial")
		}
	}
	if _, err := oauth.NewDeniedSigninCallbackResult(receipt, oauth.ValidatedCallbackURL{}); err == nil {
		t.Fatal("a denial without its callback was projected")
	}
}

// Error kinds and error strings are stable, including for nil.
func TestOAuthErrorStrings(t *testing.T) {
	var nilErr *oauth.Error
	if nilErr.Kind() != oauth.InvalidInput {
		t.Fatal("a nil error was not invalid input")
	}
	for _, err := range []error{oauth.AccessTokenInvalidRequestError{}, oauth.PopupReplayedError{}} {
		if !strings.HasPrefix(err.Error(), "oauth: ") {
			t.Fatal("unstable error text", err.Error())
		}
	}
}

// The callback allowlist refuses non-application URLs and duplicates.
func TestValidatedCallbackURLRefusesABadAllowlist(t *testing.T) {
	for name, allowlist := range map[string][]string{
		"not an application url": {"http://app.example/complete"},
		"duplicate":              {"https://app.example/complete", "https://app.example/complete"},
	} {
		if _, err := oauth.NewValidatedCallbackURL("https://app.example/complete", allowlist); err == nil {
			t.Fatal(name, "allowlist was admitted")
		}
	}
	if u := (oauth.ValidatedCallbackURL{}).URL(); u.String() != "" {
		t.Fatal("a zero callback produced a URL")
	}
}

// Zero refresh custody cannot be destroyed into use.
func TestRefreshTokenZeroCustody(t *testing.T) {
	var zero oauth.RefreshToken
	zero.Destroy()
	_, adapter, _ := refreshCoverageFixture(t, refreshTokenResponse, nil)
	if _, err := adapter.Refresh(context.Background(), zero); err == nil {
		t.Fatal("zero refresh custody was refreshed")
	}
}

// The popup callback request still validates its signin part.
func TestPopupCallbackRequestValidatesItsSignin(t *testing.T) {
	if err := (oauth.PopupCallbackRequest{Raw: "state=x"}).Validate(); err == nil {
		t.Fatal("a popup callback without its signin request was valid")
	}
}

// A query-mode profile is not a form_post callback profile.
func TestValidateFormPostCallbackRefusesQueryProfiles(t *testing.T) {
	if err := queryProfile().ValidateFormPostCallback(); err == nil {
		t.Fatal("a query profile validated as form_post")
	}
	if err := formPostProfile().ValidateFormPostCallback(); err != nil {
		t.Fatal("a form_post profile was refused", err)
	}
}

// A valid claim selection over a provider configuration the OIDC
// constructor refuses is refused too.
func TestOIDCProviderWithClaimsRefusesAnInvalidProvider(t *testing.T) {
	if p, err := oauth.NewOIDCProviderWithClaims(oauth.OIDCConfig{}, oauth.OIDCClaimProjectionConfig{Names: []string{"email"}}); err == nil || p != nil {
		t.Fatal("a valid selection adopted an invalid provider configuration")
	}
}

// A distinct-route OAuth2 callback carries its immutable UserInfo facts.
func TestOAuth2CallbackCarriesItsDetails(t *testing.T) {
	p, err := oauth.NewOAuth2UserInfoProvider(oauth2SecurityConfig("https://gitlab.example"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cb := oauth2SecurityCallback(t, p.OAuth2Profile())
	defer cb.Destroy()
	if details, ok := cb.OAuth2Details(); !ok || details.UserInfoEndpoint != "https://gitlab.example/api/v4/user" {
		t.Fatal("the distinct-route callback lost its UserInfo facts", details)
	}
}
