package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizationOwnerChainOrderRefusesNarrowingAfterWidening(t *testing.T) {
	chain := []string{
		userAnonymizationApplicationsNamespace, userAnonymizationCacheApplicationNamespace,
		userAnonymizationLocaleApplicationNamespace, userAnonymizationMFAApplicationNamespace,
		userAnonymizationConsumerOwnersNamespace,
	}
	catalog := func(namespaces ...string) []migrationHistory {
		out := make([]migrationHistory, 0, len(namespaces)+1)
		out = append(out, migrationHistory{namespace: "identity"})
		for _, namespace := range namespaces {
			out = append(out, migrationHistory{namespace: namespace})
		}
		return out
	}
	if err := requireUserAnonymizationOwnerChainOrder(catalog(chain...)); err != nil {
		t.Fatal("the fixed chain was refused", err)
	}
	if err := requireUserAnonymizationOwnerChainOrder(catalog()); err != nil {
		t.Fatal("a composition without owner applications was refused", err)
	}
	for _, narrowing := range []string{userAnonymizationCacheApplicationNamespace, userAnonymizationLocaleApplicationNamespace, userAnonymizationMFAApplicationNamespace} {
		var conflict identity.ConflictError
		if err := requireUserAnonymizationOwnerChainOrder(catalog(append(chain, narrowing)...)); !errors.As(err, &conflict) {
			t.Fatal("a per-consumer source after the widening was accepted", narrowing, err)
		}
	}
}

func TestUserAnonymizationOwnerApplicationsComposed(t *testing.T) {
	for _, test := range []struct {
		name  string
		state userAnonymizationState
		want  bool
	}{
		{"none", userAnonymizationState{}, false},
		{"pending status", userAnonymizationState{pendingStatus: true}, true},
		{"locale history", userAnonymizationState{localeOwnerApplicationHistory: true}, true},
		{"cache cleanup without owner application", userAnonymizationState{sessionCacheCleanup: &userAnonymizationSessionCacheState{}}, false},
		{"cache owner application", userAnonymizationState{sessionCacheCleanup: &userAnonymizationSessionCacheState{applyToOwner: true}}, true},
	} {
		if got := test.state.ownerApplicationsComposed(); got != test.want {
			t.Fatal(test.name, got)
		}
	}
}
