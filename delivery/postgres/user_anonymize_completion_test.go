package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizeDeliveryCompletionRefusesIncompleteConfiguration(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x33})
	if err != nil {
		t.Fatal(err)
	}
	valid := UserAnonymizeDeliveryCompletionConfig{
		MaximumDuration: time.Second, ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}},
		RetentionPolicyVersion: 1, CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key},
	}
	if _, err := valid.keys(); err != nil {
		t.Fatal("a complete configuration was refused", err)
	}
	for name, mutate := range map[string]func(*UserAnonymizeDeliveryCompletionConfig){
		"no duration":      func(c *UserAnonymizeDeliveryCompletionConfig) { c.MaximumDuration = 0 },
		"long duration":    func(c *UserAnonymizeDeliveryCompletionConfig) { c.MaximumDuration = 6 * time.Second },
		"no contract":      func(c *UserAnonymizeDeliveryCompletionConfig) { c.ConsumerContract = kernel.StatusConsumerContract{} },
		"no retention":     func(c *UserAnonymizeDeliveryCompletionConfig) { c.RetentionPolicyVersion = 0 },
		"current not kept": func(c *UserAnonymizeDeliveryCompletionConfig) { c.CurrentKeyVersion = 4 },
		"mislabelled key": func(c *UserAnonymizeDeliveryCompletionConfig) {
			c.RetainedKeys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{4: key}
			c.CurrentKeyVersion = 4
		},
		"no retained keys": func(c *UserAnonymizeDeliveryCompletionConfig) { c.RetainedKeys = nil },
	} {
		c := valid
		mutate(&c)
		if _, err := c.keys(); err == nil {
			t.Fatal("an incomplete configuration was accepted", name)
		}
	}
	if _, err := NewUserAnonymizeDeliveryCompletion(nil, nil, valid); err == nil {
		t.Fatal("a completion without a primary and custody was accepted")
	}
	if _, err := (UserAnonymizeDeliveryCompletionMigrationSource{}).Load(context.Background()); err == nil {
		t.Fatal("a completion history without a version was accepted")
	}
	var completion *UserAnonymizeDeliveryCompletion
	if _, err := completion.Complete(context.Background(), kernel.UserAnonymizeCascadeScope{}); !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("a nil completion did not refuse", err)
	}
}

// The residual check always covers the account binding and adds the signup
// and reset attributions exactly when their owner tables exist; magic-link
// messages are classified separately, never counted wholesale.
func TestUserAnonymizeDeliveryResidualFollowsInstalledAttribution(t *testing.T) {
	for _, test := range []struct {
		storage userAnonymizeDeliveryStorage
		want    []string
		absent  []string
	}{
		{userAnonymizeDeliveryStorage{}, []string{userAnonymizeDeliveryResidualAccountSQL}, []string{"registration_bindings", "capability_identity_one_use"}},
		{userAnonymizeDeliveryStorage{registrations: true}, []string{userAnonymizeDeliveryResidualSignupSQL}, []string{"capability_identity_one_use"}},
		{userAnonymizeDeliveryStorage{capabilities: true}, []string{userAnonymizeDeliveryResidualResetSQL}, []string{"registration_bindings", "magic-link"}},
	} {
		got := test.storage.residualSQL()
		for _, want := range test.want {
			if !strings.Contains(got, want) {
				t.Fatal("residual check lost an installed attribution", test.storage)
			}
		}
		for _, absent := range test.absent {
			if strings.Contains(got, absent) {
				t.Fatal("residual check read an uninstalled owner table", test.storage, absent)
			}
		}
		if strings.Contains(got, "state IN") {
			t.Fatal("residual check narrowed the states a payload can hold ciphertext in")
		}
	}
}
