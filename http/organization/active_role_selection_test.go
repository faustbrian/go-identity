package organizationhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	organization "github.com/faustbrian/go-organization"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type activeRoleSelectionOwner struct{}

var _ ActiveRoleReader = (*organization.Service)(nil)

func (activeRoleSelectionOwner) GetActiveRole(context.Context, organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error) {
	panic("selection must not read native role authority")
}
func (activeRoleSelectionOwner) GetActiveMember(context.Context, organization.ActiveOrganizationReadRequest) (organization.ActiveMemberView, error) {
	panic("selection must not read active membership")
}
func (activeRoleSelectionOwner) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	panic("selection must not authenticate")
}
func (activeRoleSelectionOwner) Name() string { return "active-role-selection-only" }
func (activeRoleSelectionOwner) Admit(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	panic("selection must not admit requests")
}
func (activeRoleSelectionOwner) AdmitStrict(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	panic("selection must not admit requests")
}

type activeRoleSelectionClock struct{ at time.Time }

func (c activeRoleSelectionClock) Now() time.Time { return c.at }

func activeRoleSelectionConfig(t *testing.T) Config {
	t.Helper()
	clock := activeRoleSelectionClock{at: time.Unix(1_800_000_000, 0).UTC()}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(activeRoleSelectionOwner{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: activeRoleSelectionOwner{}, Namespace: "active-role-selection", Now: clock.Now, Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
		panic("selection must not record degradation")
	}, MaximumDuration: time.Second, EmergencyMaximumKeys: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	return Config{Sessions: sessions, ActiveRole: activeRoleSelectionOwner{}, ActiveMember: activeRoleSelectionOwner{}, SafeRate: rate, Now: clock.Now, MaximumDuration: time.Second, Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 2048, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}}}
}

func TestActiveRoleSelectionIsIndependentAndRequiresItsOwner(t *testing.T) {
	c := activeRoleSelectionConfig(t)
	for _, roleSelected := range []bool{false, true} {
		feature, err := NewFeature(FeatureConfig{Config: c, MemberActiveGet: !roleSelected, MemberActiveRoleGet: roleSelected})
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil || len(ops) != 1 {
			t.Fatal("independent selection failed", err)
		}
		want, path := organization.ActiveMemberGet, "/v1/organization/member/active-get"
		if roleSelected {
			want, path = organization.ActiveRoleGet, "/v1/organization/member/active-role-get"
		}
		if ops[0].Record.OperationID != string(want) || ops[0].Route.Path != path || ops[0].Route.Method != http.MethodGet || ops[0].Route.RatePolicy != "rate.safe" || ops[0].Route.CSRF.Mode != identityhttp.CSRFNone {
			t.Fatal("selection changed the canonical bearer read contract")
		}
	}
	c.ActiveRole = nil
	if _, err := NewFeature(FeatureConfig{Config: c, MemberActiveRoleGet: true}); err == nil {
		t.Fatal("missing active-role owner accepted")
	}
	c.ActiveRole = (*activeRoleSelectionOwner)(nil)
	if _, err := NewFeature(FeatureConfig{Config: c, MemberActiveRoleGet: true}); err == nil {
		t.Fatal("typed-nil active-role owner accepted")
	}
}

func TestActiveRoleWireConformsToSyntheticSelectedAndNone(t *testing.T) {
	feature, err := NewFeature(FeatureConfig{Config: activeRoleSelectionConfig(t), MemberActiveRoleGet: true})
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Active role display", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/organization/member/active-role-get", "get", "responses", "200", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("missing selected display schema")
		}
	}
	for _, selected := range []bool{false, true} {
		source, summary := activeRoleDisplay(t, selected)
		response, err := projectActiveRoleSummary(source, summary)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		instance, err := parse.JSON(t.Context(), bytes.NewReader(wire), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
		if err != nil || !report.Valid() {
			t.Fatal("display contradicts selected wire contract", err, report.Diagnostics())
		}
	}
	wire := string(document.JSON())
	if !strings.Contains(wire, "CheckPermission remains authoritative") || strings.Contains(wire, `"name":"organizationID"`) {
		t.Fatal("wire invents a caller selector or an authorization result")
	}
}
