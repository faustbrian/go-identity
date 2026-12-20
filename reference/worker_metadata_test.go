package reference

import (
	"testing"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

func TestDeliveryWorkerMetadataReportsRetainedGraphCapacity(t *testing.T) {
	// This exercises the projection of the retained native graph, not native
	// delivery execution. The opaque handles are never invoked.
	slots := make(chan struct{}, 3)
	slots <- struct{}{}
	native := []*deliverypg.Worker{{}, {}}
	state := &storeState{features: &featureState{
		workers: true, delivery: &deliverypg.EnqueueService{},
		deliveryWorkers: native, deliverySlots: slots,
	}}
	workers := WorkerSet{state: state, delivery: native}
	want := DeliveryWorkerMetadata{DeliveryEnabled: true, GraphSenderConcurrency: 3}
	metadata, present := workers.DeliveryMetadata()
	if !present || metadata != want {
		t.Fatalf("delivery metadata = %+v, present = %t, want %+v", metadata, present, want)
	}
	metadata.GraphSenderConcurrency = 9
	if next, present := workers.DeliveryMetadata(); !present || next != want || len(slots) != 1 {
		t.Fatal("metadata did not preserve the detached graph capacity without using a slot")
	}
	state.mu.Lock()
	state.closed = true
	state.mu.Unlock()
	if closed, present := workers.DeliveryMetadata(); !present || closed != want {
		t.Fatal("closing a graph changed its retained configuration metadata")
	}
}

func TestDeliveryWorkerMetadataDistinguishesUnselectedFromUncomposed(t *testing.T) {
	var zero WorkerSet
	if metadata, present := zero.DeliveryMetadata(); present || metadata != (DeliveryWorkerMetadata{}) {
		t.Fatal("zero worker handle reported a configuration")
	}
	stores := StoreSet{state: &storeState{features: &featureState{}}}
	providers, err := ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := ComposeWorkers(stores, providers)
	if err != nil {
		t.Fatal(err)
	}
	if metadata, present := workers.DeliveryMetadata(); !present || metadata != (DeliveryWorkerMetadata{}) {
		t.Fatal("composed graph without delivery did not report the disabled selection")
	}
}
