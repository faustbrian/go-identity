package reference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

var _ mfahttp.AdminMFARecoveryIssueService = (*AdminMFARecoveryIssueService)(nil)

func TestAdminMFARecoveryIssueHTTPSelectionIsIndependentAndFailClosed(t *testing.T) {
	if state, err := composeAdminMFARecoveryIssueHTTP(StoreConfiguration{}, nil, nil, nil, nil); state != nil || err != nil {
		t.Fatal("unselected HTTP altered graph", err)
	}
	selected := StoreConfiguration{HTTPAdminMFARecoveryIssue: &HTTPAdminMFARecoveryIssueConfiguration{TrustedOrigins: []identityhttp.Origin{"https://login.example"}}}
	var invalid identity.InvalidInputError
	if state, err := composeAdminMFARecoveryIssueHTTP(selected, nil, nil, nil, nil); state != nil || !errors.As(err, &invalid) {
		t.Fatal("HTTP selection invented native/session/quota owners", err)
	}
	server := &Server{state: &storeState{features: &featureState{}}}
	if config, err := server.adminMFARecoveryIssueHTTPConfig(identityhttp.NetworkConfig{}, FeatureSet{state: server.state}); config != nil || err != nil {
		t.Fatal("unselected HTTP produced an adapter", err)
	}
	if feature, err := server.mfaFeature(identityhttp.NetworkConfig{}, FeatureSet{state: server.state}); feature != nil || err != nil {
		t.Fatal("unselected issuance changed existing empty MFA selection", err)
	}
}

func TestAdminMFARecoveryIssueHTTPBindsActualSelectedGoService(t *testing.T) {
	config, deps, _ := serverFixture(t)
	selection := serverOTPSelection(t, config)
	rate, err := composeHTTPRate(selection.HTTPRate, deps.PostgreSQL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.limiter.Close() })
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := session.NewSessionService(&statelessTestPrimary{}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-reference", Clock: clock.System{}, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-test-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	selection.Session = &SessionConfiguration{}
	selection.Session.Native.Execution.Clock = clock.System{}
	selection.AdminMFARecoveryIssue = &AdminMFARecoveryIssueConfiguration{Timeout: time.Second}
	selection.HTTPAdminMFARecoveryIssue = &HTTPAdminMFARecoveryIssueConfiguration{TrustedOrigins: []identityhttp.Origin{"https://login.example"}, AdminNamespace: "unit-admin-issue", AdminKey: [32]byte{1}, Denied: func(context.Context, organizationhttp.AdminRateEvent) error { return nil }}
	// This real concrete native executor deliberately has no authority configured.
	// It lets the adapter prove the exact selected handle and denial, not fake a
	// committed queue. Real committed issuance remains the consumer fixture's job.
	native := &adminMFARecoveryIssueState{capture: &sessionpg.AdminMFARecoveryIssueApprovalCapture{}, issuer: &sessionpg.AdminMFARecoveryIssueExecutor{}}
	sessions := &sessionState{reader: reader}
	sessions.config.Cookie = cookie
	httpOwner, err := composeAdminMFARecoveryIssueHTTP(selection, native, sessions, rate, nil)
	if err != nil || httpOwner == nil {
		t.Fatal("compose selected real owner binding", err)
		return
	}
	t.Cleanup(httpOwner.close)
	if !httpOwner.ownsAdmin {
		t.Fatal("standalone selection lost quota ownership")
	}
	borrowSelection := selection
	borrowSelection.HTTPAdminMFARecoveryIssue = &HTTPAdminMFARecoveryIssueConfiguration{TrustedOrigins: []identityhttp.Origin{"https://login.example"}}
	borrowed, err := composeAdminMFARecoveryIssueHTTP(borrowSelection, native, sessions, rate, []*organizationhttp.AdminRateLimiter{httpOwner.admin})
	if err != nil || borrowed == nil {
		t.Fatal("compose selected shared administrative quota", err)
		return
	}
	if borrowed.admin != httpOwner.admin || borrowed.ownsAdmin {
		t.Fatal("selected issuance split shared administrative quota", err)
	}
	borrowed.close()
	if !httpOwner.admin.Configured() {
		t.Fatal("borrowed quota close invalidated another owner")
	}
	if duplicate, err := composeAdminMFARecoveryIssueHTTP(selection, native, sessions, rate, []*organizationhttp.AdminRateLimiter{httpOwner.admin}); duplicate != nil || err == nil {
		t.Fatal("conflicting private quota silently replaced existing shared owner")
	}
	selection.HTTPAdminMFARecoveryIssue.TrustedOrigins[0] = "https://changed.example"
	state := &storeState{lifetime: context.Background(), features: &featureState{composed: true, ready: true, timeout: time.Second, session: sessions, adminMFARecoveryIssue: native, httpAdminMFARecoveryIssue: httpOwner}}
	server := &Server{state: state}
	features := FeatureSet{state: state}
	network := config.HTTP.Network
	bound, err := server.adminMFARecoveryIssueHTTPConfig(network, features)
	if err != nil || bound == nil {
		t.Fatal("bind actual selected Go service", err)
		return
	}
	handle, ok := bound.Native.(*AdminMFARecoveryIssueService)
	if !ok || handle.state != state || bound.Sessions != reader || bound.Rate != httpOwner.admin || bound.Cookie != cookie || bound.TrustedOrigins[0] != "https://login.example" {
		t.Fatal("HTTP replaced native service/session/quota authority")
	}
	result, err := bound.Native.Issue(t.Context(), session.GetRequest{}, session.CSRFToken{}, identity.IdempotencyKey{}, mfa.AdminMFARecoveryIssueIntent{}, mfa.AdminMFARecoveryIssueApprovalReference{}, "192.0.2.13")
	if err == nil || result != (identity.CommandResult{}) || state.active != 0 {
		t.Fatal("unconfigured actual native executor fabricated a queue result or leaked lifetime")
	}
	feature, err := server.mfaFeature(network, features)
	if err != nil || feature == nil || len(feature.Operations()) != 1 || feature.Operations()[0].Record.OperationID != "identity.admin.mfa-recovery-issue" {
		t.Fatal("selected Reference route requires another MFA HTTP profile", err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://login.example/v1/admin/mfa-recovery-issue", nil)
	feature.Operations()[0].Handler.ServeHTTP(response, request)
	if response.Code == http.StatusOK {
		t.Fatal("missing browser custody reached a fake success")
	}
	state.closed = true
	if config, err := server.adminMFARecoveryIssueHTTPConfig(network, features); config != nil || err == nil {
		t.Fatal("closed graph retained usable native binding")
	}
}

func TestAdminMFARecoveryIssueHTTPConfigurationDoesNotExportCustody(t *testing.T) {
	config := HTTPAdminMFARecoveryIssueConfiguration{AdminNamespace: "sensitive-namespace", AdminKey: [32]byte{1}}
	if fmt.Sprintf("%+v", config) != "reference.HTTPAdminMFARecoveryIssueConfiguration(redacted)" {
		t.Fatal("configuration formatting disclosed deployment custody")
	}
	if wire, err := json.Marshal(config); err == nil || len(wire) != 0 {
		t.Fatal("configuration exported JSON")
	}
	if wire, err := config.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("configuration exported text")
	}
}
