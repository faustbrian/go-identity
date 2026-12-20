package reference

// DeliveryWorkerMetadata is detached configuration metadata for the selected
// Reference worker graph, not its readiness or permission to process delivery.
type DeliveryWorkerMetadata struct {
	// DeliveryEnabled is whether the graph selected and composed durable delivery.
	DeliveryEnabled bool
	// GraphSenderConcurrency is the shared sender ceiling across all composed
	// delivery workers, or zero when delivery is unselected. It is not an
	// individual retained policy's sender concurrency or a worker claim limit.
	GraphSenderConcurrency int
}

// DeliveryMetadata reads the retained worker selection and graph-wide sender
// ceiling. The boolean distinguishes a composed graph with delivery disabled
// from an absent or incomplete worker handle. Closing the graph does not erase
// its configuration metadata. The read neither claims a slot nor runs a worker.
func (w WorkerSet) DeliveryMetadata() (DeliveryWorkerMetadata, bool) {
	return readDeliveryWorkerMetadata(w.state)
}

func readDeliveryWorkerMetadata(state *storeState) (DeliveryWorkerMetadata, bool) {
	if state == nil {
		return DeliveryWorkerMetadata{}, false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	features := state.features
	if features == nil || !features.workers {
		return DeliveryWorkerMetadata{}, false
	}
	if features.delivery == nil {
		return DeliveryWorkerMetadata{}, true
	}
	// ComposeWorkers publishes the native workers together. ProcessDeliveryOne
	// acquires deliverySlots before claiming, so its capacity is the actual
	// graph-wide bound, even if some slots are occupied at the time of this read.
	capacity := cap(features.deliverySlots)
	if len(features.deliveryWorkers) == 0 || capacity == 0 {
		return DeliveryWorkerMetadata{}, false
	}
	return DeliveryWorkerMetadata{DeliveryEnabled: true, GraphSenderConcurrency: capacity}, true
}
