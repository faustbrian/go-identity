package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizationSignupDeliveryRequiresPasswordSignup(t *testing.T) {
	c := StoreConfiguration{
		UserAnonymization: &UserAnonymizationConfiguration{
			QueuedDelivery: &UserAnonymizationQueuedDeliveryConfig{EnableSignup: true},
		},
		Delivery: &DeliveryConfiguration{Enqueue: deliverypg.EnqueueConfig{StateTracking: true}},
	}
	worker, err := composeUserAnonymizationQueuedDelivery(c, nil, nil, time.Second)
	var invalid identity.InvalidInputError
	if worker != nil || !errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_signup_delivery" {
		t.Fatal("original signup cleanup must require the native password signup profile")
	}
}

func TestUserAnonymizationSignupDeliveryRequiresWorker(t *testing.T) {
	var worker *UserAnonymizationQueuedDeliveryWorker
	got, err := worker.EraseQueuedSignup(t.Context(), kernel.UserAnonymizeCascadeScope{})
	var unavailable identity.UnavailableError
	if got != (deliverypg.UserAnonymizePayloadResult{}) || !errors.As(err, &unavailable) {
		t.Fatal("an absent Reference worker cannot erase signup delivery")
	}
}
