package reference

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// The risk clock-lead swaps follow the shared history and are allocated above
// every shared identity/risk/postgres version, so schema export at a shared
// target never selects a swap before the table it alters.
func TestRiskClockLeadHistoryFollowsSharedTables(t *testing.T) {
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}}
	catalog, err := stores.migrationCatalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lead := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_risk_clock_lead" })
	if lead != 1 || len(catalog[lead].history) != 9 || len(catalog[lead].guards) != 3 {
		t.Fatal("risk clock lead does not directly follow the shared history", lead)
	}
	shared := uint64(0)
	for _, step := range catalog[0].history {
		if catalog[0].owners[step.Version()] == "identity/risk/postgres" {
			shared = max(shared, uint64(step.Version()))
		}
	}
	for _, step := range catalog[lead].history {
		if catalog[lead].owners[step.Version()] != "identity/risk/postgres" || uint64(step.Version()) <= shared {
			t.Fatal("clock-lead step not above every shared risk version", step.Version(), shared)
		}
	}
	captcha, err := captchaClockLeadMigrationHistory(context.Background(), "captcha_store")
	if err != nil || len(captcha.history) != 6 || captcha.history[0].Version() != clockLeadVersionBase {
		t.Fatal("captcha clock lead history", err)
	}
}

// The OAuth preview clock lead is selected only with preview retirement,
// which it must follow. It then directly follows identity_social_oauth in its
// own namespace, above every identity/oauth/postgres version that history
// uses, including the activated maintenance suffix. Without retirement it is
// absent, so a retirement installed later never follows it.
func TestProxyPreviewClockLeadFollowsThePreviewHistory(t *testing.T) {
	for _, phase := range []OAuthProxyMaintenanceSchema{0, OAuthProxyMaintenanceExpand, OAuthProxyMaintenanceActivate} {
		stores := StoreSet{state: &storeState{
			config: VelocityStoreConfiguration{Schema: "preview_risk"}, proxyMaintenance: phase,
			features: &featureState{socialOAuth: &socialOAuthState{schema: "preview_oauth"}, oauthProxyPreview: &oauthProxyPreviewState{}},
		}}
		base, err := (StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "preview_risk"}}}).migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		catalog, err := stores.socialOAuthMigrationCatalog(t.Context(), base[:1])
		if err != nil {
			t.Fatal(err)
		}
		preview := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_social_oauth" })
		if phase == 0 {
			if preview < 0 || slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_social_oauth_preview_clock_lead" }) {
				t.Fatal("preview clock lead selected without preview retirement")
			}
			continue
		}
		if preview < 0 || preview+1 >= len(catalog) || catalog[preview+1].namespace != "identity_social_oauth_preview_clock_lead" {
			t.Fatal("preview clock lead does not directly follow the preview history", phase)
		}
		lead := catalog[preview+1]
		highest := catalog[preview].history[len(catalog[preview].history)-1].Version()
		if len(lead.history) != 3 || lead.history[0].Version() <= highest || len(lead.guards) != 1 {
			t.Fatal("preview clock lead not allocated above the preview history", phase, highest)
		}
	}
}

// mfaClockLeadFixture is the password, TOTP, recovery and OTP MFA graph, whose
// session schema ends in record binding v9.
func mfaClockLeadFixture() StoreSet {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", signinSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment", passwordMFA: true, passwordTOTP: true, passwordRecovery: true, passwordOTP: true}
	return StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c}}}
}

// The MFA clock lead follows every record history of the eligible session
// schema, last in the catalog and above every shared session version.
func TestMFAClockLeadFollowsTheLastRecordHistory(t *testing.T) {
	catalog, err := mfaClockLeadFixture().migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	lead := len(catalog) - 1
	if catalog[lead].namespace != mfaClockLeadHistory || mfaClockLeadCatalogSchema(catalog) != "session_store" || len(catalog[lead].history) != 3 {
		t.Fatal("MFA clock lead is not the last history of the v9 session schema")
	}
	shared := uint64(0)
	for _, step := range catalog[0].history {
		if catalog[0].owners[step.Version()] == "identity/session/postgres" {
			shared = max(shared, uint64(step.Version()))
		}
	}
	for _, step := range catalog[lead].history {
		if catalog[lead].owners[step.Version()] != "identity/session/postgres" || uint64(step.Version()) <= shared {
			t.Fatal("MFA clock lead not above every shared session version", step.Version(), shared)
		}
	}
	for _, history := range catalog[:lead] {
		for _, guard := range mfaClockLeadReadinessGuards(history, history.guards, "session_store") {
			for _, constraint := range guard.constraints {
				if guard.schema == "session_store" && (strings.HasPrefix(constraint, sessionRecordConstraintPrefix) && constraint != mfaClockLeadRecordGuard || strings.HasPrefix(constraint, sessionContinuationGuardPrefix) && constraint != mfaClockLeadContinuationGuard) {
					t.Fatal("readiness still requires a predecessor the clock lead replaced", history.namespace, constraint)
				}
			}
		}
	}
}

func TestMFAClockLeadPredecessorRule(t *testing.T) {
	for _, tc := range []struct {
		name    string
		records []string
		lead    bool
	}{
		{"v9 last", []string{"session_record_binding_v7", "session_record_binding_v8", "session_record_binding_v9"}, true},
		{"passkey after v9", []string{"session_record_binding_v9", "session_record_binding_passkey_mfa_v1"}, true},
		{"trusted device after v9", []string{"session_record_binding_v9", "session_record_binding_trusted_device_v1"}, true},
		{"no v9", []string{"session_record_binding_v8", "session_record_binding_passkey_mfa_v1"}, false},
		{"v8 last", []string{"session_record_binding_v9", "session_record_binding_v8"}, false},
		{"security key last", []string{"session_record_binding_v9", "session_record_binding_security_key_mfa_v1"}, false},
		{"security key before passkey without OAuth MFA", []string{"session_record_binding_v9", "session_record_binding_security_key_mfa_v1", "session_record_binding_passkey_mfa_v1"}, false},
		{"phone OTP followed by OAuth MFA", []string{"session_record_binding_v9", "session_record_binding_phone_otp_mfa_v1", "session_record_binding_oauth_mfa_v1"}, true},
	} {
		var catalog []migrationHistory
		for _, record := range tc.records {
			catalog = append(catalog, migrationHistory{namespace: record, guards: []migrationGuard{{version: 1, schema: "session_store", constraints: []string{"sessions." + record}}}})
		}
		out, err := (StoreSet{state: &storeState{}}).mfaClockLeadMigrationCatalog(t.Context(), catalog)
		if err != nil || (mfaClockLeadCatalogSchema(out) == "session_store") != tc.lead {
			t.Fatal(tc.name, err)
		}
	}
}

// A wrong clock-lead schema stops readiness as incompatible; only a failed
// read is unavailable.
func TestMFAClockLeadReadinessClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		reason ReadinessCode
		ready  bool
	}{
		{"installed", nil, "", true},
		{"missing or wrong pair", identity.ForbiddenError{}, "schema_incompatible", false},
		{"replaced pair", errors.Join(identity.ForbiddenError{}, sessionpg.ErrMFAClockLeadReplaced), "schema_incompatible", false},
		{"stopped before cutover", errors.Join(identity.ForbiddenError{}, sessionpg.ErrMFAClockLeadIncomplete), "schema_incompatible", false},
		{"stopped before cutover, unjoined", sessionpg.ErrMFAClockLeadIncomplete, "schema_incompatible", false},
		{"read failed", identity.UnavailableError{}, "schema_unavailable", false},
	} {
		if reason, ready := mfaClockLeadReadiness(tc.err); reason != tc.reason || ready != tc.ready {
			t.Fatal(tc.name, reason, ready)
		}
	}
}

// Once the preview clock lead is selected, readiness requires its shape check
// in place of the preview retirement shape check its cutover replaced.
func TestProxyPreviewClockLeadReadinessReplacesRetirementShape(t *testing.T) {
	stores := StoreSet{state: &storeState{
		config: VelocityStoreConfiguration{Schema: "preview_risk"}, proxyMaintenance: OAuthProxyMaintenanceExpand,
		features: &featureState{socialOAuth: &socialOAuthState{schema: "preview_oauth"}, oauthProxyPreview: &oauthProxyPreviewState{}},
	}}
	base, err := (StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "preview_risk"}}}).migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := stores.socialOAuthMigrationCatalog(t.Context(), base[:1])
	if err != nil {
		t.Fatal(err)
	}
	preview := catalog[slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_social_oauth" })]
	retirement, lead := false, false
	for _, guard := range proxyPreviewClockLeadReadinessGuards(catalog, preview, preview.guards) {
		retirement = retirement || slices.Contains(guard.constraints, proxyPreviewRetirementShapeName)
		lead = lead || slices.Contains(guard.constraints, proxyPreviewClockLeadShapeName)
	}
	if retirement || !lead {
		t.Fatal("readiness still requires the replaced retirement shape", retirement, lead)
	}
}
