package reference

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

var _ organizationhttp.RecipientInvitationDetailReader = (*OrganizationRecipientInvitationDetailReader)(nil)

func recipientInvitationHTTPSelection() StoreConfiguration {
	return StoreConfiguration{
		Organization: &OrganizationConfiguration{Invitations: &OrganizationInvitationConfiguration{}},
		Session:      &SessionConfiguration{},
		HTTPRate:     &HTTPRateConfiguration{MaximumDuration: time.Second},
		HTTPOrganization: &HTTPOrganizationConfiguration{
			InvitationGet:              true,
			RecipientInvitationDetails: true,
			SafeNamespace:              "recipient-detail-safe",
			EmergencyMaximumKeys:       16,
			Degraded:                   func(context.Context, identityhttp.SafeRateEvent) error { return nil },
		},
	}
}

func TestOrganizationRecipientInvitationDetailHTTPRequiresExplicitGet(t *testing.T) {
	c := recipientInvitationHTTPSelection()
	c.HTTPOrganization.InvitationGet = false
	c.HTTPOrganization.InvitationListMine = true
	native := &organizationState{invitations: &organizationpg.InvitationService{}}
	// Construction is pure: this native quota holder has no database, and no
	// handler or owner read is invoked by these configuration tests.
	owner, err := composeOrganizationHTTP(c, native, &httpRateState{backend: &ratepg.Store{}})
	if owner != nil {
		owner.close()
	}
	if err == nil || owner != nil {
		t.Fatal("recipient view silently accepted without the selected get operation")
	}
}

func TestOrganizationRecipientInvitationDetailHTTPRequiresNativeInvitations(t *testing.T) {
	c := recipientInvitationHTTPSelection()
	if owner, err := composeOrganizationHTTP(c, &organizationState{}, &httpRateState{backend: &ratepg.Store{}}); err == nil || owner != nil {
		t.Fatal("recipient HTTP view invented an invitation owner")
	}
}

func TestOrganizationRecipientInvitationDetailHTTPServerContribution(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "manager-default"
		if selected {
			name = "recipient-opt-in"
		}
		t.Run(name, func(t *testing.T) {
			server, network, primary := recipientInvitationHTTPServer(t, selected)
			reader, err := server.organizationRecipientInvitationDetailHTTPReader(server.state.features.httpOrganization.config)
			if err != nil {
				t.Fatal("selected recipient handle unavailable", err)
			}
			if selected {
				borrowed, ok := reader.(*OrganizationRecipientInvitationDetailReader)
				if !ok || borrowed.state != server.state {
					t.Fatal("HTTP composition bypassed the selected Reference recipient handle")
				}
			} else if reader != nil {
				t.Fatal("manager default selected a recipient detail handle")
			}
			feature, err := server.organizationFeature(network)
			if err != nil || feature == nil {
				t.Fatal("selected organization contribution failed", err)
			}
			operations := feature.Operations()
			if len(operations) != 1 || operations[0].Record.OperationID != "identity.organization.invitation.get" {
				t.Fatal("recipient view selected a new route or operation")
			}
			var wire struct {
				Parameters []struct {
					Name     string `json:"name"`
					Required bool   `json:"required"`
				} `json:"parameters"`
			}
			if operations[0].Wire == nil || json.Unmarshal(operations[0].Wire.Definition, &wire) != nil {
				t.Fatal("selected get lost concrete wire metadata")
			}
			parameters := make(map[string]bool)
			for _, parameter := range wire.Parameters {
				parameters[parameter.Name] = parameter.Required
			}
			_, recipientView := parameters["view"]
			organizationRequired, organizationPresent := parameters["organizationID"]
			if recipientView != selected || !organizationPresent || organizationRequired != !selected || !parameters["invitationID"] {
				t.Fatal("Reference did not preserve the explicitly selected query views")
			}
			if primary.calls != 0 {
				t.Fatal("descriptor composition performed an authentication read")
			}
		})
	}
}

func recipientInvitationHTTPServer(t *testing.T, selected bool) (*Server, identityhttp.NetworkConfig, *statelessTestPrimary) {
	t.Helper()
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	primary := &statelessTestPrimary{}
	sessions, err := session.NewSessionService(primary, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-reference", Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: localeReadUnavailableRate{}, Namespace: "recipient-descriptor", Now: time.Now, MaximumDuration: time.Second, EmergencyMaximumKeys: 16, Degraded: func(context.Context, identityhttp.SafeRateEvent) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rate.Close() })
	state := &storeState{features: &featureState{
		composed:     true,
		session:      &sessionState{reader: sessions},
		organization: &organizationState{invitations: &organizationpg.InvitationService{}, maximum: time.Second},
		httpOrganization: &organizationHTTPState{
			config: HTTPOrganizationConfiguration{InvitationGet: true, RecipientInvitationDetails: selected},
			safe:   rate,
		},
	}}
	network := identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 1024, MaximumBodyBytes: 1024, MaximumDecodedBytes: 1024, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "login.example", TenantID: "tenant"}}}
	return &Server{state: state}, network, primary
}
