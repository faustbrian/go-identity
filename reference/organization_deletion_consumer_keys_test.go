package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// materialAt is the fixture's key material seed under version.
func materialAt(t *testing.T, version uint32, seed byte) identity.LifecycleAcknowledgementEvidenceKey {
	t.Helper()
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, [32]byte{seed})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func consumerKeysFixture(t *testing.T) (composed, reconciled []string, closure OrganizationDeletionClosureConfiguration) {
	t.Helper()
	key := func(version uint32, seed byte) identity.LifecycleAcknowledgementEvidenceKey {
		k, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, [32]byte{seed})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	composed = []string{"organization", "identity/session", "sso", "authorization", "audit"}
	reconciled = []string{"organization", "identity/session", "authorization", "audit"}
	closure = OrganizationDeletionClosureConfiguration{
		EvidenceKey: key(1, 1), SessionEvidenceKey: key(1, 2), AuthorizationEvidenceKey: key(1, 3),
		AuditEvidenceKeys:    map[uint32]identity.LifecycleAcknowledgementEvidenceKey{7: key(7, 4), 3: key(3, 5)},
		ExternalConsumerKeys: map[string][]identity.LifecycleAcknowledgementEvidenceKey{"sso": {key(1, 6), key(2, 7)}},
	}
	return composed, reconciled, closure
}

func TestOrganizationDeletionConsumerKeysGiveEachConsumerItsOwnKeys(t *testing.T) {
	composed, reconciled, closure := consumerKeysFixture(t)
	keys, err := organizationDeletionConsumerKeys(composed, reconciled, closure)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]identity.LifecycleAcknowledgementEvidenceKey{
		"organization": {closure.EvidenceKey}, "identity/session": {closure.SessionEvidenceKey}, "authorization": {closure.AuthorizationEvidenceKey},
		"audit": {closure.AuditEvidenceKeys[3], closure.AuditEvidenceKeys[7]}, "sso": closure.ExternalConsumerKeys["sso"],
	}
	if len(keys) != len(want) {
		t.Fatal("the consumer keys name other consumers", len(keys))
	}
	for consumer, list := range want {
		if !slices.Equal(keys[consumer], list) {
			t.Fatal("a consumer did not get exactly its own keys", consumer)
		}
	}
	// The result is the composition's own copy.
	closure.ExternalConsumerKeys["sso"][0] = closure.EvidenceKey
	if keys["sso"][0] == closure.EvidenceKey {
		t.Fatal("the external keys alias the configuration")
	}
}

func TestOrganizationDeletionConsumerKeysRefuseMissingForeignAndSharedKeys(t *testing.T) {
	for name, change := range map[string]func(composed, reconciled *[]string, c *OrganizationDeletionClosureConfiguration){
		"reconciled consumer without its key": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.SessionEvidenceKey = identity.LifecycleAcknowledgementEvidenceKey{}
		},
		"external consumer without keys": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			delete(c.ExternalConsumerKeys, "sso")
		},
		"external entry with no keys": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["sso"] = nil
		},
		"external entry for a reconciled consumer": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["organization"] = []identity.LifecycleAcknowledgementEvidenceKey{c.ExternalConsumerKeys["sso"][1]}
			c.ExternalConsumerKeys["sso"] = c.ExternalConsumerKeys["sso"][:1]
		},
		"external entry for an uncomposed consumer": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["scim"] = []identity.LifecycleAcknowledgementEvidenceKey{c.ExternalConsumerKeys["sso"][1]}
			c.ExternalConsumerKeys["sso"] = c.ExternalConsumerKeys["sso"][:1]
		},
		"a key two consumers share": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["sso"] = []identity.LifecycleAcknowledgementEvidenceKey{c.EvidenceKey}
		},
		"a reconciled consumer reusing another's key": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.AuthorizationEvidenceKey = c.SessionEvidenceKey
		},
		"a key repeated within a consumer": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["sso"] = append(c.ExternalConsumerKeys["sso"], c.ExternalConsumerKeys["sso"][0])
		},
		"a zero external key": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["sso"] = []identity.LifecycleAcknowledgementEvidenceKey{{}}
		},
		"audit without keys": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) { c.AuditEvidenceKeys = nil },
		"another consumer's material at another version": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["sso"] = []identity.LifecycleAcknowledgementEvidenceKey{materialAt(t, 2, 1)}
		},
		"its own material at two versions": func(_, _ *[]string, c *OrganizationDeletionClosureConfiguration) {
			c.ExternalConsumerKeys["sso"] = append(c.ExternalConsumerKeys["sso"], materialAt(t, 9, 6))
		},
	} {
		composed, reconciled, closure := consumerKeysFixture(t)
		change(&composed, &reconciled, &closure)
		_, err := organizationDeletionConsumerKeys(composed, reconciled, closure)
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_organization_deletion_consumer_keys" {
			t.Fatal("consumer keys accepted or refused for another reason", name, err)
		}
	}
}
