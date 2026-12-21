package reference

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestEnterpriseSAMLMetadataRefreshAdoptsOnlyCommittedNativeSuccessor(t *testing.T) {
	current := EnterpriseSAMLConfiguration{Profile: ssopg.StaticSAMLLoginProfile{
		ProviderID: "provider", OrganizationID: "organization", ProviderVersion: 3,
		CredentialGeneration: 1, MappingVersion: 1, TrustedOrigin: "https://rp.example",
	}, IDPInitiated: &EnterpriseSAMLIDPConfiguration{MaximumAge: 20},
		Logout: &EnterpriseSAMLLogoutConfiguration{}, LogoutStart: &EnterpriseSAMLLogoutStartConfiguration{}}
	committed := sso.ProviderCredentialsRotateResult{ProviderID: "provider", Version: 4, Active: true,
		Completion: identity.CommandResult{Outcome: identity.CommitOutcomeCommitted,
			Feature: &identity.FeatureReceipt{BeforeVersion: 3, AfterVersion: 4}}}
	successor, err := enterpriseSAMLMetadataRefreshSuccessor(current, committed)
	if err != nil || successor == nil || successor.Profile.ProviderVersion != 4 {
		t.Fatal("committed native refresh did not select its actual successor", err)
	}
	want := current
	want.Profile.ProviderVersion = 4
	if !reflect.DeepEqual(*successor, want) || current.Profile.ProviderVersion != 3 || successor.IDPInitiated != current.IDPInitiated || successor.Logout != current.Logout || successor.LogoutStart != current.LogoutStart {
		t.Fatal("successor changed original graph references or non-version configuration")
	}
	for _, mutation := range []struct {
		name  string
		alter func(*sso.ProviderCredentialsRotateResult)
	}{
		{"unknown", func(r *sso.ProviderCredentialsRotateResult) { r.Completion.Outcome = identity.CommitOutcomeUnknown }},
		{"in_progress", func(r *sso.ProviderCredentialsRotateResult) { r.Completion.Outcome = identity.CommitOutcomeInProgress }},
		{"reconciliation", func(r *sso.ProviderCredentialsRotateResult) { r.ReconciliationRequired = true }},
		{"inactive", func(r *sso.ProviderCredentialsRotateResult) { r.Active = false }},
		{"provider", func(r *sso.ProviderCredentialsRotateResult) { r.ProviderID = "other" }},
		{"version", func(r *sso.ProviderCredentialsRotateResult) { r.Version++ }},
		{"no_receipt", func(r *sso.ProviderCredentialsRotateResult) { r.Completion.Feature = nil }},
		{"before", func(r *sso.ProviderCredentialsRotateResult) { r.Completion.Feature.BeforeVersion-- }},
		{"after", func(r *sso.ProviderCredentialsRotateResult) { r.Completion.Feature.AfterVersion++ }},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			out := committed
			feature := *committed.Completion.Feature
			out.Completion.Feature = &feature
			mutation.alter(&out)
			if candidate, err := enterpriseSAMLMetadataRefreshSuccessor(current, out); candidate != nil || !errors.Is(err, sso.ErrUnavailable) {
				t.Fatal("unconfirmed native outcome exposed a successor", err)
			}
		})
	}
}

func TestEnterpriseSAMLMetadataRefreshRequiresConcreteSelectedOwner(t *testing.T) {
	if selected, err := NewEnterpriseSAMLMetadataRefresh(EnterpriseSAMLConfiguration{}, nil, ssopg.SAMLMetadataRefreshApproval{}); selected != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("metadata refresh accepted no native owner", err)
	}
	var selected *EnterpriseSAMLMetadataRefresh
	if successor, _, err := selected.Refresh(t.Context(), ssopg.ProviderSAMLMetadataRefreshRequest{}); successor != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("zero metadata toolkit exposed successor", err)
	}
}

func TestEnterpriseSAMLMetadataRefreshCustodyCannotBeSerialized(t *testing.T) {
	selected := EnterpriseSAMLMetadataRefresh{current: EnterpriseSAMLConfiguration{Profile: ssopg.StaticSAMLLoginProfile{TrustedOrigin: "https://private-reference.example"}}}
	if strings.Contains(fmt.Sprintf("%+v", selected), "private-reference") {
		t.Fatal("metadata toolkit formatter disclosed retained configuration")
	}
	if _, err := json.Marshal(selected); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("metadata toolkit JSON serialized retained configuration", err)
	}
	if _, err := selected.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("metadata toolkit text serialized retained configuration", err)
	}
}
