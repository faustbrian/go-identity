package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationMagicLinkDeliveryRequiresNativeRequest(t *testing.T) {
	c := StoreConfiguration{
		UserAnonymization: &UserAnonymizationConfiguration{
			QueuedDelivery: &UserAnonymizationQueuedDeliveryConfig{EnableMagicLink: true},
		},
		Delivery: &DeliveryConfiguration{Enqueue: deliverypg.EnqueueConfig{StateTracking: true}},
	}
	worker, err := composeUserAnonymizationQueuedDelivery(c, nil, nil, time.Second)
	var invalid identity.InvalidInputError
	if worker != nil || !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_magic_link_delivery" {
		t.Fatal("magic-link cleanup must require the native request profile")
	}
}

func TestUserAnonymizationMagicLinkDeliveryRequiresOptIn(t *testing.T) {
	var worker *UserAnonymizationQueuedDeliveryWorker
	got, err := worker.EraseQueuedMagicLink(t.Context(), kernel.UserAnonymizeCascadeScope{}, "", 1)
	var unavailable identity.UnavailableError
	if got != (deliverypg.UserAnonymizeMagicLinkPayloadResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("an absent Reference worker cannot erase magic-link delivery")
	}
	var stores StoreSet
	source, err := stores.UserAnonymizationMagicLinkDeliveryMigrationSource()
	if source != nil || !errors.As(err, &unavailable) {
		t.Fatal("the concurrent origin index must not be offered without selection")
	}
}
