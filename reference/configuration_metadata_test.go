package reference

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

func TestConfigurationMetadataSelectionPreservesIndependentOwners(t *testing.T) {
	server := configurationMetadataServer()
	selectors := []DiagnosticsSelector{
		DiagnosticHTTPTransportLimits, DiagnosticOrganizationLimits,
		DiagnosticHTTPPreAuthSessionLifetime, DiagnosticHTTPEnterpriseSAMLSessionLifetime,
		DiagnosticSCIMProtocolLimits, DiagnosticDomainProofPolicy,
	}
	read := func(selectors ...DiagnosticsSelector) DiagnosticsSummary {
		t.Helper()
		selection, err := NewDiagnosticsContext(selectors...)
		if err != nil {
			t.Fatal(err)
		}
		result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
		if err != nil {
			t.Fatal(err)
		}
		return result.Summary
	}
	for i, selector := range selectors {
		summary := read(selector)
		var want [6]bool
		want[i] = true
		if got := configurationMetadataPresence(summary); got != want {
			t.Fatalf("selector %d returned sections %v, want %v", selector, got, want)
		}
	}
	legacy := read(DiagnosticDeployment, DiagnosticStartupLifecycle, DiagnosticMigration, DiagnosticPostgreSQL, DiagnosticDeliveryWorkers)
	if got := configurationMetadataPresence(legacy); got != ([6]bool{}) {
		t.Fatal("existing selections included unrequested configuration sections", got)
	}
	all := append(selectors, DiagnosticDeployment, DiagnosticStartupLifecycle, DiagnosticMigration, DiagnosticPostgreSQL, DiagnosticDeliveryWorkers)
	snapshot := read(all...)
	if got := configurationMetadataPresence(snapshot); got != ([6]bool{true, true, true, true, true, true}) {
		t.Fatal("combined selection lost an owner", got)
	}
	transport, _ := snapshot.HTTPTransportLimits()
	if transport != (HTTPTransportLimitsMetadata{MaximumParsedHeaderBytes: 8192, MaximumURLBytes: 2048,
		MaximumBodyBytes: 4096, MaximumDecodedBytes: 3072, MaximumFields: 41, MaximumDepth: 7, HandlerTimeout: 5 * time.Second}) {
		t.Fatal("transport metadata changed the retained router limits", transport)
	}
	org, _ := snapshot.OrganizationLimits()
	if org != (OrganizationLimitMetadata{OrganizationEnabled: true, MaximumPerUser: 13, MaximumMembers: 137, MaximumTeams: 0}) {
		t.Fatal("organization metadata changed a retained bound or valid disabled team selection", org)
	}
	preauth, _ := snapshot.HTTPPreAuthSessionLifetime()
	if preauth != (SessionLifetimeMetadata{RememberDefault: false, AbsoluteTTL: 72 * time.Hour,
		IdleTTL: 36 * time.Hour, RefreshAfter: 30 * time.Hour, FreshFor: 22 * time.Hour}) {
		t.Fatal("pre-auth metadata changed configured values or treated false as absent", preauth)
	}
	saml, _ := snapshot.HTTPEnterpriseSAMLSessionLifetime()
	if saml != (SessionLifetimeMetadata{RememberDefault: true, AbsoluteTTL: 48 * time.Hour,
		IdleTTL: 12 * time.Hour, RefreshAfter: 6 * time.Hour, FreshFor: time.Hour}) {
		t.Fatal("SAML lifetime was conflated with the independent pre-auth owner", saml)
	}
	domain, _ := snapshot.DomainProofPolicy()
	if domain != (DomainProofPolicyMetadata{Method: sso.DomainProofDNS, EvidenceMaximumAge: 36 * time.Hour, ChallengeTTL: 17 * time.Minute}) {
		t.Fatal("domain policy changed its independent durations", domain)
	}
	protocol, _ := snapshot.SCIMProtocolLimits()
	if protocol.ManagedResources == nil || protocol.ManagedResources.GroupMembers == nil || *protocol.ManagedResources.GroupMembers != 0 || protocol.ManagedResources.Limits.PageMax != 19 || protocol.ManagedResources.Limits.ErrorDetailBytes != 0 || protocol.ManagedResources.Bulk != nil || protocol.PreprovisionedBulk != nil {
		t.Fatal("SCIM metadata lost selected zero bounds or invented absent profiles", protocol)
	}

	// Retained owners are immutable in a real graph. Changing this synthetic
	// fixture distinguishes a detached observation from deferred owner reads.
	server.state.features.organization.permissionConfig.MaximumMembers = 999
	server.state.features.httpManagedSCIMUsers.limits.PageMax = 23
	server.state.closed = true
	if retained, _ := snapshot.OrganizationLimits(); retained != org {
		t.Fatal("an earlier summary changed with its synthetic source")
	}
	if retained, _ := snapshot.SCIMProtocolLimits(); !reflect.DeepEqual(retained, protocol) {
		t.Fatal("an earlier SCIM summary changed with its synthetic source")
	}
	closed := read(selectors...)
	if got := configurationMetadataPresence(closed); got != ([6]bool{true, true, true, true, true, true}) {
		t.Fatal("closing a graph erased retained configuration metadata")
	}
}

func TestConfigurationMetadataDistinguishesAbsenceFromDisabled(t *testing.T) {
	selection, err := NewDiagnosticsContext(DiagnosticHTTPTransportLimits, DiagnosticOrganizationLimits,
		DiagnosticHTTPPreAuthSessionLifetime, DiagnosticHTTPEnterpriseSAMLSessionLifetime,
		DiagnosticSCIMProtocolLimits, DiagnosticDomainProofPolicy)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{state: &storeState{features: &featureState{composed: true}}}
	result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
	if err != nil {
		t.Fatal(err)
	}
	if got := configurationMetadataPresence(result.Summary); got != ([6]bool{false, true, false, false, true, false}) {
		t.Fatal("unavailable owner metadata was conflated with composed-disabled metadata", got)
	}
	if org, _ := result.Summary.OrganizationLimits(); org != (OrganizationLimitMetadata{}) {
		t.Fatal("unselected organization profile acquired configuration", org)
	}
	if protocol, _ := result.Summary.SCIMProtocolLimits(); protocol != (SCIMProtocolLimitsMetadata{}) {
		t.Fatal("unselected SCIM profiles acquired configuration", protocol)
	}
	if got := configurationMetadataPresence(DiagnosticsSummary{}); got != ([6]bool{}) {
		t.Fatal("zero summary invented configuration", got)
	}
}

func TestConfigurationMetadataSelectionAndCancellation(t *testing.T) {
	selectors := []DiagnosticsSelector{DiagnosticHTTPTransportLimits, DiagnosticOrganizationLimits,
		DiagnosticHTTPPreAuthSessionLifetime, DiagnosticHTTPEnterpriseSAMLSessionLifetime,
		DiagnosticSCIMProtocolLimits, DiagnosticDomainProofPolicy}
	for _, selector := range selectors {
		selection, err := NewDiagnosticsContext(selector, selector)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || selection != (DiagnosticsContext{}) {
			t.Fatal("duplicate selection did not fail without a context")
		}
	}
	if _, err := NewDiagnosticsContext(255); err == nil {
		t.Fatal("unknown selection accepted")
	}
	selection, err := NewDiagnosticsContext(selectors...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err := configurationMetadataServer().ReferenceDiagnostics(ctx, ReferenceDiagnosticsRequest{Context: selection})
	if !errors.Is(err, context.Canceled) || result != (ReferenceDiagnosticsResult{}) {
		t.Fatal("cancelled call returned configuration metadata")
	}
}

func TestConfigurationMetadataSCIMSummaryOwnsEveryReturnedPointer(t *testing.T) {
	want := SCIMProtocolLimitsMetadata{
		ManagedResources: &SCIMManagedProtocolLimitsMetadata{
			Limits: SCIMResourceLimitsMetadata{PageMax: 19}, GroupMembers: new(0),
			Bulk: &SCIMBulkLimitsMetadata{MaxOperations: 13, MaxPayloadBytes: 120_000},
		},
		PreprovisionedBulk: &SCIMPreprovisionedBulkLimitsMetadata{
			DiscoveryPageMax: new(31), Bulk: &SCIMBulkLimitsMetadata{MaxOperations: 17, MaxResponseBytes: 190_000},
		},
	}
	// Keep the expected pointer tree independent so a shallow projection cannot
	// mutate the summary and the oracle together.
	summary := DiagnosticsSummary{scimProtocolLimits: SCIMProtocolLimitsMetadata{
		ManagedResources: &SCIMManagedProtocolLimitsMetadata{
			Limits: SCIMResourceLimitsMetadata{PageMax: 19}, GroupMembers: new(0),
			Bulk: &SCIMBulkLimitsMetadata{MaxOperations: 13, MaxPayloadBytes: 120_000},
		},
		PreprovisionedBulk: &SCIMPreprovisionedBulkLimitsMetadata{
			DiscoveryPageMax: new(31), Bulk: &SCIMBulkLimitsMetadata{MaxOperations: 17, MaxResponseBytes: 190_000},
		},
	}, hasSCIMProtocolLimits: true}
	copyOfSummary := summary
	got, present := summary.SCIMProtocolLimits()
	if !present || !reflect.DeepEqual(got, want) {
		t.Fatal("SCIM summary changed selected policy scalars")
	}
	got.ManagedResources.Limits.PageMax = 1
	*got.ManagedResources.GroupMembers = 99
	got.ManagedResources.Bulk.MaxOperations = 2
	*got.PreprovisionedBulk.DiscoveryPageMax = 3
	got.PreprovisionedBulk.Bulk.MaxResponseBytes = 4
	for _, retained := range []DiagnosticsSummary{summary, copyOfSummary} {
		next, present := retained.SCIMProtocolLimits()
		if !present || !reflect.DeepEqual(next, want) {
			t.Fatal("caller mutation changed a retained summary or its copy")
		}
	}
}

func configurationMetadataPresence(summary DiagnosticsSummary) [6]bool {
	_, transport := summary.HTTPTransportLimits()
	_, organization := summary.OrganizationLimits()
	_, preauth := summary.HTTPPreAuthSessionLifetime()
	_, saml := summary.HTTPEnterpriseSAMLSessionLifetime()
	_, protocol := summary.SCIMProtocolLimits()
	_, domain := summary.DomainProofPolicy()
	return [6]bool{transport, organization, preauth, saml, protocol, domain}
}

func configurationMetadataServer() *Server {
	preauth := session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: 72 * time.Hour,
		IdleTTL: 36 * time.Hour, RefreshAfter: 30 * time.Hour, FreshFor: 22 * time.Hour}
	saml := session.LifetimeConfig{Default: session.PersistentSession, AbsoluteTTL: 48 * time.Hour,
		IdleTTL: 12 * time.Hour, RefreshAfter: 6 * time.Hour, FreshFor: time.Hour}
	limits := scim.DefaultLimits()
	limits.PageDefault, limits.PageMax, limits.ErrorDetailBytes = 7, 19, 0
	return &Server{
		handlerTimeout: 5 * time.Second,
		httpTransportLimits: identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 2048,
			MaximumBodyBytes: 4096, MaximumDecodedBytes: 3072, MaximumFields: 41, MaximumDepth: 7},
		state: &storeState{features: &featureState{
			composed: true,
			organization: &organizationState{permissionConfig: organization.Config{MaximumPerUser: 13, MaximumMembers: 137,
				Domains: organization.DomainConfig{EvidenceMaximumAge: 36 * time.Hour}}},
			httpPreAuth:           &preAuthHTTPState{lifetime: preauth},
			enterpriseSAML:        &enterpriseSAMLState{http: &HTTPEnterpriseSAMLConfiguration{Lifetime: saml}},
			httpManagedSCIMUsers:  &managedSCIMUsersState{limits: limits, listGroups: true, maxGroupMembers: 0},
			ssoDomainVerification: &ssoDomainVerificationState{scope: SSODomainVerificationConfiguration{ChallengeTTL: 17 * time.Minute}},
		}},
	}
}
