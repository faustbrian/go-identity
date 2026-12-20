package reference

import "testing"

func TestPasswordRecoverySessionRefreshRequiresExplicitNativeOwners(t *testing.T) {
	if _, err := ComposeStoresWithPasswordRecoverySessionRefresh(StoreConfiguration{}, ReferenceDependencies{}); err == nil {
		t.Fatal("recovery refresh selected without original native owners or refresh configuration")
	}
}
