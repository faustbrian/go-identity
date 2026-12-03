package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestDurableLastLoginHistoryDoesNotActivateNativeService(t *testing.T) {
	state := &storeState{features: &featureState{composed: true, session: &sessionState{lastLoginHistorySchema: "session_test"}}}
	stores := StoreSet{state: state}
	catalog, err := stores.sessionLastLoginMethodMigrationCatalog(t.Context(), nil)
	if err != nil || len(catalog) != 1 || catalog[0].namespace != "identity_session_last_login_method" || len(catalog[0].history) != 4 {
		t.Fatal("retained optional session history did not resolve", err)
	}
	for i, step := range catalog[0].history {
		if uint64(step.Version()) != uint64(i+1) || catalog[0].owners[step.Version()] != "identity/session/postgres" {
			t.Fatal("optional history changed its ordered owning source")
		}
	}
	var unavailable identity.UnavailableError
	if handle, err := (FeatureSet{state: state}).SessionLastLoginMethods(); handle != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining optional storage enabled a feature without consent configuration", err)
	}
	state.features.session.lastLoginHistorySchema = ""
	catalog, err = stores.sessionLastLoginMethodMigrationCatalog(t.Context(), nil)
	if err != nil || len(catalog) != 0 {
		t.Fatal("unselected graph added durable tracking history", err)
	}
}

func TestDurableLastLoginSelectionRequiresAnExplicitWriterAndHistory(t *testing.T) {
	policy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "reference-test", NoticeVersion: "explicit-v1", Methods: []session.LoginMethodID{"password"}, Retention: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, history := range []bool{false, true} {
		c := StoreConfiguration{Session: &SessionConfiguration{LastLoginMethodHistory: history, LastLoginMethod: &policy}}
		if _, err := composeSessionLastLoginMethods(c, ReferenceDependencies{}, &sessionState{}); err == nil {
			t.Fatal("durable tracking was selected without its real password writer", history)
		}
	}
}
