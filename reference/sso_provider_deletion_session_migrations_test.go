package reference

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Enterprise OIDC or SAML logout selected before or after provider deletion must
// not change the installed deletion histories' SQL, checksums or guards.
func TestSSOProviderDeletionSessionHistoryIgnoresLogoutCoSelection(t *testing.T) {
	owner := &ssoProviderDeletionState{provider: ssopg.ProviderServiceConfig{Session: sessionpg.Config{Schema: "reference_sessions"}}}
	stores := StoreSet{state: &storeState{features: &featureState{ssoProviderDeletionSession: &ssoProviderDeletionSessionState{owner: owner}}}}
	var canonical []migrationHistory
	for _, selected := range [][]string{
		nil,
		{enterpriseOIDCLogoutSessionHistory},
		{enterpriseOIDCLogoutSessionHistory, "identity_enterprise_saml_logout_start_session"},
		nil,
	} {
		var prior []migrationHistory
		for _, namespace := range selected {
			prior = append(prior, migrationHistory{namespace: namespace})
		}
		got, err := stores.ssoProviderDeletionSessionMigrationCatalog(t.Context(), prior)
		if err != nil {
			t.Fatal(selected, err)
		}
		var deletion []migrationHistory
		for _, h := range got {
			if strings.HasPrefix(h.namespace, "identity_sso_provider_deletion_session") {
				deletion = append(deletion, h)
			}
		}
		if len(deletion) != 3 {
			t.Fatal("provider deletion histories missing", selected, len(deletion))
		}
		if canonical == nil {
			canonical = deletion
		} else if !reflect.DeepEqual(deletion, canonical) {
			t.Fatal("logout co-selection changed a provider deletion history identity, checksum or guard", selected)
		}
	}
	index := slices.IndexFunc(canonical, func(h migrationHistory) bool { return h.namespace == ssoProviderDeletionSessionOwnerHistory })
	if index < 0 || len(canonical[index].guards) == 0 || canonical[index].guards[0].version != 1 ||
		canonical[index].guards[0].constraintValue != "identity.sso.provider-deletion.session-revoke" ||
		!slices.Equal(canonical[index].guards[0].constraints, ssoProviderDeletionSessionRevocationGuards) {
		t.Fatal("introducing step lost its guard over every known purpose constraint")
	}
}
