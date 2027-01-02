package emailhttp_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	identityhttp "github.com/faustbrian/go-identity/http"
	emailhttp "github.com/faustbrian/go-identity/http/email"
)

// profiledService dispatches nothing; it only satisfies the profiled owner.
type profiledService struct{}

func (profiledService) VerificationRateSource(context.Context, capability.Proof, string, authorization.DecisionContext) (identity.UserID, string, time.Duration, error) {
	return "", "", 0, identity.UnavailableError{}
}

func (profiledService) VerificationConfirm(context.Context, email.VerificationConfirmRequest) (email.VerificationConfirmResult, error) {
	return email.VerificationConfirmResult{}, identity.UnavailableError{}
}

// The sign-in profile is its own confirmation selection with its own wire:
// the child sign-in schema, with the challenge fields only when selected.
func TestEmailFeatureSelectsVerificationSignin(t *testing.T) {
	for _, mfa := range []bool{false, true} {
		f := newSigninFixture(t)
		f.config.MFAContinuation = mfa
		feature, err := emailhttp.NewFeature(emailhttp.FeatureConfig{VerificationSignin: &f.config})
		if err != nil {
			t.Fatal(err)
		}
		_, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Email", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		wire := string(doc.JSON())
		if !strings.Contains(wire, `"signedIn"`) || strings.Contains(wire, `"challengeRequired"`) != mfa {
			t.Fatalf("mfa=%t: the sign-in wire was not selected", mfa)
		}
		signup, _, _ := fixture(t)
		if _, err := emailhttp.NewFeature(emailhttp.FeatureConfig{VerificationSignin: &f.config, SignupConfirmation: &signup}); err == nil {
			t.Fatal("two confirmation profiles shared the route")
		}
	}
}

func TestEmailFeaturePropagatesSelectionFailures(t *testing.T) {
	base, _, _ := fixture(t)
	broken := newSigninFixture(t)
	broken.config.Audience = ""
	profiledOwnerless := emailhttp.ProfiledConfirmationConfig{Network: base.Network, Rate: base.Rate, Origin: base.Origin, ActorID: base.ActorID, PolicyRevision: base.PolicyRevision, Now: base.Now, MaximumDuration: base.MaximumDuration}
	profiledBroken := profiledOwnerless
	profiledBroken.Service = profiledService{}
	profiledBroken.Origin = "not an origin"
	for name, c := range map[string]emailhttp.FeatureConfig{
		"sign-in":              {VerificationSignin: &broken.config},
		"removal":              {AddressRemove: &emailhttp.RemovalConfig{}},
		"verification request": {VerificationRequest: &emailhttp.RequestConfig{}},
		"change request":       {ChangeRequest: &emailhttp.RequestConfig{}},
		"current address":      {CurrentAddressChangeRequest: &emailhttp.CurrentAddressRequestConfig{}},
		"address get":          {AddressGet: &emailhttp.AddressQueryConfig{}},
		"address list":         {AddressList: &emailhttp.AddressQueryConfig{}},
		"profiled ownerless":   {ProfiledConfirmation: &profiledOwnerless},
		"profiled broken":      {ProfiledConfirmation: &profiledBroken},
		"signup":               {SignupConfirmation: &emailhttp.ConfirmationConfig{}},
		"managed":              {ManagedConfirmation: &emailhttp.ManagedConfirmationConfig{}},
		"change confirmation":  {ChangeConfirmation: &emailhttp.ChangeConfirmationConfig{}},
	} {
		if _, err := emailhttp.NewFeature(c); err == nil {
			t.Errorf("%s: a broken selection became a feature", name)
		}
	}
}
