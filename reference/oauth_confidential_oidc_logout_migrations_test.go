package reference

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthConfidentialOIDCLogoutAppendsNativeHistory(t *testing.T) {
	const owner ModuleID = "oauth-server/postgres"
	selected := &oauthConfidentialOIDCState{schema: "oauth_store", sessionSchema: "session_store"}
	baseline, err := oauthConfidentialOIDCMigrationHistory(t.Context(), selected.schema)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
	if err != nil || !reflect.DeepEqual(unchanged, baseline) {
		t.Fatal("an unselected logout changed the published issuer history", err)
	}
	selected.logout = &oauthConfidentialOIDCLogoutState{}
	history, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
	if err != nil {
		t.Fatal(err)
	}
	native, err := (oauthpg.EndSessionMigrationSource{Base: fixedMigrationSource(baseline.history), Schema: selected.schema, Version: 7}).Load(t.Context())
	if err != nil || !slices.Equal(history.history, native) || !slices.Equal(history.history[:len(baseline.history)], baseline.history) {
		t.Fatal("logout did not append the exact native suffix to the unchanged installed prefix", err)
	}
	if history.namespace != baseline.namespace || len(history.guards) != len(baseline.guards)+1 ||
		!reflect.DeepEqual(history.guards[:len(baseline.guards)], baseline.guards) {
		t.Fatal("logout replaced the issuer ledger or its historical collision guards")
	}
	guard := history.guards[len(history.guards)-1]
	if guard.schema != selected.schema || !slices.Contains(guard.tables, "issued_id_token_hints") || !slices.Contains(guard.tables, "end_session_original") {
		t.Fatal("logout readiness omitted its selected native hint store or original-operation fence")
	}
	for _, installed := range []int{0, len(baseline.history), len(history.history)} {
		records := oidcLogoutMigrationRecords(t, history.history[:installed])
		status := history.project(records)[owner]
		plan, err := migrations.PlanUp(history.history, records)
		if err != nil || len(plan.Steps()) != len(history.history)-installed || status.RequiredVersion != 7 {
			t.Fatal("fresh or existing issuer cannot select only its original pending suffix", err, status)
		}
		want := MigrationRequired
		if installed == len(history.history) {
			want = MigrationCompatible
		}
		if status.Compatibility != want {
			t.Fatal("issuer readiness did not follow exact installed logout history", status)
		}
	}
}

func TestOAuthPublicOIDCSilentAppendsExactNativeHistory(t *testing.T) {
	const owner ModuleID = "oauth-server/postgres"
	selected := &oauthConfidentialOIDCState{schema: "oauth_store", public: true}
	baseline, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
	if err != nil {
		t.Fatal(err)
	}
	selected.silent = true
	silent, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
	if err != nil {
		t.Fatal(err)
	}
	want, err := (oauthpg.ConsentExpiryMigrationSource{Base: fixedMigrationSource(baseline.history), Schema: selected.schema, Version: 8}).Load(t.Context())
	if err != nil || !slices.Equal(silent.history, want) ||
		silent.namespace != baseline.namespace || len(silent.guards) != len(baseline.guards)+1 ||
		!reflect.DeepEqual(silent.guards[:len(baseline.guards)], baseline.guards) {
		t.Fatal("silent mode did not append the exact native expiry suffix", err)
	}
	rows := oidcLogoutMigrationRecords(t, baseline.history)
	plan, err := migrations.PlanUp(silent.history, rows)
	if err != nil || len(plan.Steps()) != 1 || silent.project(rows)[owner].Compatibility != MigrationRequired {
		t.Fatal("existing public issuer did not require exactly its forward silent migration", err)
	}
	rows = oidcLogoutMigrationRecords(t, silent.history)
	if status := silent.project(rows)[owner]; status.RequiredVersion != 8 || status.Compatibility != MigrationCompatible {
		t.Fatal("installed expiry migration did not make the selected issuer ready", status)
	}
}

func TestOAuthPublicOIDCFreshKeepsSelectedNativeHistory(t *testing.T) {
	for _, silent := range []bool{false, true} {
		selected := &oauthConfidentialOIDCState{schema: "oauth_store", public: true, silent: silent}
		baseline, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
		if err != nil {
			t.Fatal(err)
		}
		selected.fresh = true
		fresh, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
		if err != nil || fresh.namespace != baseline.namespace ||
			!slices.Equal(fresh.history, baseline.history) || !reflect.DeepEqual(fresh.guards, baseline.guards) {
			t.Fatalf("fresh login changed installed history or guards (silent: %t): %v", silent, err)
		}
	}
}

func TestOAuthConfidentialOIDCLogoutReusesSharedSessionHistory(t *testing.T) {
	const schema = "session_store"
	native, err := (sessionpg.SSOOIDCLogoutMigrationSource{Schema: schema, Version: 1, ValidationVersion: 2, PreviousConstraint: "session_revocations_purpose_check"}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := oauthConfidentialOIDCLogoutSessionMigrationCatalog(t.Context(), nil, schema)
	if err != nil || len(fresh) != 1 || fresh[0].namespace != enterpriseOIDCLogoutSessionHistory || !slices.Equal(fresh[0].history, native) {
		t.Fatal("RP logout did not select the native shared revocation expansion", err)
	}
	if len(fresh[0].guards) != 1 || fresh[0].guards[0].schema != schema || fresh[0].guards[0].constraintValue != "'identity.oauth-server.end-session'" {
		t.Fatal("RP logout readiness does not require the exact purpose in the selected session schema")
	}
	for installed := 0; installed <= len(native); installed++ {
		records := oidcLogoutMigrationRecords(t, native[:installed])
		status := fresh[0].project(records)["identity/session/postgres"]
		plan, err := migrations.PlanUp(fresh[0].history, records)
		if err != nil || len(plan.Steps()) != len(native)-installed || status.RequiredVersion != 2 {
			t.Fatal("shared session history cannot retain an installed expansion or select its pending validation", err)
		}
		want := MigrationRequired
		if installed == len(native) {
			want = MigrationCompatible
		}
		if status.Compatibility != want {
			t.Fatal("session readiness accepted an absent or unvalidated expansion", status)
		}
	}
	existing, err := appendEnterpriseOIDCLogoutSessionMigrations(t.Context(), nil, schema)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := oauthConfidentialOIDCLogoutSessionMigrationCatalog(t.Context(), existing, schema)
	if err != nil || len(combined) != len(existing) || !slices.Equal(combined[0].history, existing[0].history) {
		t.Fatal("selecting RP logout duplicated or rewrote an existing federation history", err)
	}
	if existing[0].guards[0].constraintValue != "" {
		t.Fatal("logout selection mutated another catalog's discovery guards")
	}
	state := &storeState{features: &featureState{enterpriseSAML: &enterpriseSAMLState{sessionSchema: schema, logoutStart: &enterpriseSAMLLogoutStartState{}}}}
	guards := readinessCatalogGuards(state, combined[0])
	if guards[0].constraints[0] != "session_revocations."+enterpriseSAMLLogoutStartConstraint || guards[0].constraintValue != "'identity.oauth-server.end-session'" {
		t.Fatal("combined SAML readiness lost the retained RP purpose or required the removed predecessor")
	}
	if _, err := oauthConfidentialOIDCLogoutSessionMigrationCatalog(t.Context(), existing, "other_sessions"); err == nil {
		t.Fatal("a shared ledger for another session schema satisfied the selected issuer")
	} else {
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) {
			t.Fatal("a conflicting selected session schema did not fail as invalid composition", err)
		}
	}
}

func oidcLogoutMigrationRecords(t *testing.T, history []migrations.Migration) []migrations.Record {
	t.Helper()
	records := make([]migrations.Record, len(history))
	for i, step := range history {
		var err error
		records[i], err = migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(1700000000, 0), time.Millisecond, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	return records
}
