package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type oauth2OrganizationUpdateFixture struct{ calls int }

func (u *oauth2OrganizationUpdateFixture) UpdateSSOOAuth2Organization(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, session.Session) error {
	u.calls++
	return nil
}

func TestSSOOAuth2OrganizationUpdateRequiresDependency(t *testing.T) {
	var typedNil *oauth2OrganizationUpdateFixture
	for _, test := range []struct {
		name   string
		update SSOOAuth2OrganizationUpdate
	}{
		{name: "nil"},
		{name: "typed nil", update: typedNil},
	} {
		t.Run(test.name, func(t *testing.T) {
			effect := &SSOOAuth2SigninEffect{}
			receipt, err := effect.ApplyWithOrganizationUpdate(t.Context(), kernel.Work{}, nil, identity.Command{}, session.PreAuthTransaction{}, test.update)
			if !errors.Is(err, session.ErrInvalidSessionCommand) || receipt != (identity.FeatureReceipt{}) {
				t.Fatal("missing organization participant did not return an empty invalid-command result", err)
			}
		})
	}
}

func TestSSOOAuth2OrganizationUpdateRequiresNativeEffect(t *testing.T) {
	for _, effect := range []*SSOOAuth2SigninEffect{nil, {}} {
		update := &oauth2OrganizationUpdateFixture{}
		receipt, err := effect.ApplyWithOrganizationUpdate(t.Context(), kernel.Work{}, nil, identity.Command{}, session.PreAuthTransaction{}, update)
		if !errors.Is(err, session.ErrInvalidSessionCommand) || receipt != (identity.FeatureReceipt{}) || update.calls != 0 {
			t.Fatal("unconfigured effect invoked the organization participant", err)
		}
	}
}
