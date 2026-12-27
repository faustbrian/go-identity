package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

// The delivery completion needs an eraser for every payload it waits for: the
// queued cleaner with expired erasure, and the signup, reset and magic-link
// erasers exactly when those flows are composed.
func TestUserAnonymizationDeliveryCompletionRequiresEveryEraser(t *testing.T) {
	if got, err := composeUserAnonymizationDeliveryCompletion(StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}}, nil, nil, time.Second); err != nil || got != nil {
		t.Fatal("an unselected delivery completion composed", err)
	}
	base := func() StoreConfiguration {
		return StoreConfiguration{Delivery: &DeliveryConfiguration{}, UserAnonymization: &UserAnonymizationConfiguration{
			DeliveryCompletion: &UserAnonymizationDeliveryCompletionConfig{CurrentKeyVersion: 1},
			QueuedDelivery:     &UserAnonymizationQueuedDeliveryConfig{EnableExpiredUncertain: true},
		}}
	}
	for name, mutate := range map[string]func(*StoreConfiguration){
		"no delivery":                func(c *StoreConfiguration) { c.Delivery = nil },
		"no queued cleaner":          func(c *StoreConfiguration) { c.UserAnonymization.QueuedDelivery = nil },
		"no expired erasure":         func(c *StoreConfiguration) { c.UserAnonymization.QueuedDelivery.EnableExpiredUncertain = false },
		"signup without its eraser":  func(c *StoreConfiguration) { c.PasswordSignup = &PasswordSignupConfiguration{} },
		"signup eraser without flow": func(c *StoreConfiguration) { c.UserAnonymization.QueuedDelivery.EnableSignup = true },
		"reset without its eraser": func(c *StoreConfiguration) {
			c.PasswordReset = &PasswordResetConfiguration{Native: passwordpg.ResetConfig{Request: &passwordpg.ResetRequestConfig{}}}
		},
		"magic link without its eraser": func(c *StoreConfiguration) { c.MagicLink = &MagicLinkConfiguration{} },
	} {
		c := base()
		mutate(&c)
		_, err := composeUserAnonymizationDeliveryCompletion(c, nil, nil, time.Second)
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_user_anonymization_delivery_completion" {
			t.Fatal("delivery completion composed without a needed eraser", name, err)
		}
	}
}

// The completion is refused without delivery, and opt-in beside it: a graph
// that composes delivery without it stays valid, and its cascade stays
// pending until the completion is selected.
func TestUserAnonymizationDeliveryCompletionNeedsDelivery(t *testing.T) {
	orphan := StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{DeliveryCompletion: &UserAnonymizationDeliveryCompletionConfig{CurrentKeyVersion: 1}}}
	if invalid, ok := errors.AsType[identity.InvalidInputError](validateUserAnonymizationSelection(orphan)); !ok || invalid.Field != "reference_user_anonymization_delivery_completion" {
		t.Fatal("a delivery completion without delivery was accepted")
	}
	if invalid, ok := errors.AsType[identity.InvalidInputError](validateUserAnonymizationSelection(StoreConfiguration{Delivery: &DeliveryConfiguration{}, UserAnonymization: &UserAnonymizationConfiguration{}})); ok && invalid.Field == "reference_user_anonymization_delivery_completion" {
		t.Fatal("delivery without the completion was refused")
	}
}

// The completion's native ledger namespace fits the migration ledger's
// 46-byte bound, which an overlong name fails only at discovery.
func TestUserAnonymizationDeliveryCompletionNamespaceFitsTheLedger(t *testing.T) {
	if len(UserAnonymizationDeliveryCompletionMigrationNamespace) > 63-len("golib_migrations_") {
		t.Fatal("the delivery completion namespace exceeds the migration ledger bound")
	}
}
