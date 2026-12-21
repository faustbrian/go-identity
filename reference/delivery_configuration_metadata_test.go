package reference

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

func TestDeliveryConfigurationMetadataReadsExactRetainedOwner(t *testing.T) {
	for _, tc := range []struct {
		name          string
		receiptBudget *int
		wantBudget    int
	}{
		{name: "receipt tracking without callbacks"},
		{name: "normalized callback budget", receiptBudget: new(0), wantBudget: 16384},
		{name: "explicit callback budget", receiptBudget: new(4096), wantBudget: 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			features, workers, stores, input, server := deliveryConfigurationMetadataGraph(t, tc.receiptBudget)
			want := DeliveryConfigurationMetadata{Policies: []deliverypg.PolicyMetadata{
				{Version: 2, Attempts: 2, SenderTimeout: 3 * time.Second, SenderConcurrency: 4, BackoffCeilings: []time.Duration{0, time.Second}, DedupeTTL: 2 * time.Hour},
				{Version: 9, Attempts: 3, SenderTimeout: 6 * time.Second, SenderConcurrency: 7, BackoffCeilings: []time.Duration{0, 2 * time.Second, 8 * time.Second}, DedupeTTL: 5 * time.Hour},
			}, ProviderReceiptBytes: tc.wantBudget}
			// Mutating construction inputs must not change the retained owner.
			input.Delivery.Enqueue.Policies[2].BackoffCeilings[1] = time.Minute
			delete(input.Delivery.Enqueue.Policies, 9)
			if input.Delivery.Enqueue.Receipts != nil {
				input.Delivery.Enqueue.Receipts.MaxBodyBytes = 512
			}
			before := stores.state.pool.Stats()
			metadata, present := features.DeliveryConfigurationMetadata()
			if !present || !reflect.DeepEqual(metadata, want) {
				t.Fatalf("metadata = %+v, present = %t; want %+v", metadata, present, want)
			}
			metadata.Policies[0].BackoffCeilings[1] = time.Hour
			metadata.Policies[1].Attempts = 1
			metadata.Policies[0] = deliverypg.PolicyMetadata{}
			if retained, present := features.DeliveryConfigurationMetadata(); !present || !reflect.DeepEqual(retained, want) {
				t.Fatal("caller changed retained policy or backoff metadata")
			}
			selection, err := NewDiagnosticsContext(DiagnosticDeliveryConfiguration, DiagnosticDeliveryWorkers, DiagnosticStartupLifecycle)
			if err != nil {
				t.Fatal(err)
			}
			request := ReferenceDiagnosticsRequest{Context: selection}
			result, err := server.ReferenceDiagnostics(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			metadata, present = result.Summary.DeliveryConfiguration()
			if !present || !reflect.DeepEqual(metadata, want) {
				t.Fatalf("diagnostics = %+v, present = %t; want %+v", metadata, present, want)
			}
			copied := result.Summary
			metadata.Policies[0].BackoffCeilings[1] = time.Hour
			metadata.Policies[1].Attempts = 1
			metadata.Policies[0] = deliverypg.PolicyMetadata{}
			for _, summary := range []DiagnosticsSummary{result.Summary, copied} {
				retained, present := summary.DeliveryConfiguration()
				if !present || !reflect.DeepEqual(retained, want) {
					t.Fatal("caller changed a diagnostic snapshot or its copy")
				}
				retained.Policies[0].BackoffCeilings[1] = time.Hour
				retained.Policies[1] = deliverypg.PolicyMetadata{}
			}
			if retained, present := features.DeliveryConfigurationMetadata(); !present || !reflect.DeepEqual(retained, want) {
				t.Fatal("diagnostics changed its feature-owned source")
			}
			if worker, present := result.Summary.DeliveryWorkers(); !present || worker != (DeliveryWorkerMetadata{DeliveryEnabled: true, GraphSenderConcurrency: 4}) {
				t.Fatal("per-policy metadata replaced the independent graph-wide sender ceiling")
			}
			if worker, present := workers.DeliveryMetadata(); !present || worker.GraphSenderConcurrency != 4 {
				t.Fatal("delivery configuration read changed worker metadata")
			}
			if lifecycle, present := result.Summary.Lifecycle(); !present || lifecycle != DiagnosticsStarting {
				t.Fatal("metadata read changed startup lifecycle")
			}
			if readiness := server.Readiness(t.Context()); readiness.Ready || len(readiness.Failures) != 1 || readiness.Failures[0] != "not_initialized" {
				t.Fatal("configuration observation established readiness")
			}
			if after := stores.state.pool.Stats(); after != before || len(stores.state.features.deliverySlots) != 0 {
				t.Fatal("metadata read performed database I/O or acquired a worker slot")
			}
			if err := stores.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			if metadata, present := features.DeliveryConfigurationMetadata(); !present || !reflect.DeepEqual(metadata, want) {
				t.Fatal("closure erased retained delivery configuration")
			}
			closed, err := server.ReferenceDiagnostics(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			if metadata, present := closed.Summary.DeliveryConfiguration(); !present || !reflect.DeepEqual(metadata, want) {
				t.Fatal("closed diagnostics lost delivery configuration")
			}
			if state, present := closed.Summary.Lifecycle(); !present || state != DiagnosticsStopped {
				t.Fatal("closed diagnostics did not preserve stopped lifecycle")
			}
		})
	}
}

func TestDeliveryConfigurationMetadataDistinguishesUnavailableAndUnselected(t *testing.T) {
	features, _, _, _, server := deliveryConfigurationMetadataGraph(t, nil)
	owner := features.state.features.delivery
	for name, selected := range map[string]FeatureSet{
		"zero handle":         {},
		"no feature graph":    {state: &storeState{}},
		"uncomposed owner":    {state: &storeState{features: &featureState{delivery: owner}}},
		"unselected delivery": {state: &storeState{features: &featureState{composed: true}}},
		"incomplete owner":    {state: &storeState{features: &featureState{composed: true, delivery: &deliverypg.EnqueueService{}}}},
	} {
		t.Run(name, func(t *testing.T) {
			metadata, present := selected.DeliveryConfigurationMetadata()
			if present || !reflect.DeepEqual(metadata, DeliveryConfigurationMetadata{}) {
				t.Fatal("unavailable owner invented delivery configuration")
			}
		})
	}
	selection, err := NewDiagnosticsContext(DiagnosticDeliveryWorkers)
	if err != nil {
		t.Fatal(err)
	}
	result, err := server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
	if err != nil {
		t.Fatal(err)
	}
	for _, summary := range []DiagnosticsSummary{{}, result.Summary} {
		if metadata, present := summary.DeliveryConfiguration(); present || !reflect.DeepEqual(metadata, DeliveryConfigurationMetadata{}) {
			t.Fatal("worker-only or zero summary exposed unselected delivery configuration")
		}
	}
	selection, err = NewDiagnosticsContext(DiagnosticDeliveryConfiguration)
	if err != nil {
		t.Fatal(err)
	}
	absent := &Server{state: &storeState{features: &featureState{composed: true}}}
	result, err = absent.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
	if err != nil {
		t.Fatal(err)
	}
	if metadata, present := result.Summary.DeliveryConfiguration(); present || !reflect.DeepEqual(metadata, DeliveryConfigurationMetadata{}) {
		t.Fatal("selected absent owner invented a default delivery policy")
	}
	result, err = server.ReferenceDiagnostics(t.Context(), ReferenceDiagnosticsRequest{Context: selection})
	if err != nil {
		t.Fatal(err)
	}
	if _, present := result.Summary.DeliveryWorkers(); present {
		t.Fatal("delivery configuration selected worker metadata implicitly")
	}
}

func TestDeliveryConfigurationMetadataPreservesDiagnosticsSelectionAndCancellation(t *testing.T) {
	all := []DiagnosticsSelector{
		DiagnosticDeployment, DiagnosticStartupLifecycle, DiagnosticMigration, DiagnosticPostgreSQL,
		DiagnosticDeliveryWorkers, DiagnosticHTTPTransportLimits, DiagnosticOrganizationLimits,
		DiagnosticHTTPPreAuthSessionLifetime, DiagnosticHTTPEnterpriseSAMLSessionLifetime,
		DiagnosticSCIMProtocolLimits, DiagnosticDomainProofPolicy, DiagnosticLocalizationConfiguration,
		DiagnosticDeliveryConfiguration,
	}
	selection, err := NewDiagnosticsContext(all...)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(all)
	if reversed, err := NewDiagnosticsContext(all...); err != nil || reversed != selection {
		t.Fatal("selection depends on order")
	}
	for _, selectors := range [][]DiagnosticsSelector{
		nil, {0}, {255}, {DiagnosticDeliveryConfiguration, DiagnosticDeliveryConfiguration},
		append(slices.Clone(all), DiagnosticDeliveryConfiguration),
	} {
		selected, err := NewDiagnosticsContext(selectors...)
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || selected != (DiagnosticsContext{}) {
			t.Fatal("invalid selection returned metadata or wrong error")
		}
	}
	selection, err = NewDiagnosticsContext(DiagnosticDeliveryConfiguration)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, server := deliveryConfigurationMetadataGraph(t, nil)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancelDeadline := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelDeadline()
	for _, tc := range []struct {
		ctx context.Context
		err error
	}{{canceled, context.Canceled}, {expired, context.DeadlineExceeded}} {
		if result, err := server.ReferenceDiagnostics(tc.ctx, ReferenceDiagnosticsRequest{Context: selection}); !errors.Is(err, tc.err) || result != (ReferenceDiagnosticsResult{}) {
			t.Fatal("cancellation returned a partial configuration summary")
		}
	}
}

func deliveryConfigurationMetadataGraph(t *testing.T, receiptBudget *int) (FeatureSet, WorkerSet, StoreSet, StoreConfiguration, *Server) {
	t.Helper()
	c, deps, workerConfig := notificationRetryGraphFixture(t)
	c.Delivery.Enqueue.Policies = map[uint64]delivery.Config{
		2: {Production: true, Attempts: 2, SenderTimeout: 3 * time.Second, SenderConcurrency: 4, BackoffCeilings: []time.Duration{0, time.Second}, DedupeTTL: 2 * time.Hour},
		9: {Production: true, Attempts: 3, SenderTimeout: 6 * time.Second, SenderConcurrency: 7, BackoffCeilings: []time.Duration{0, 2 * time.Second, 8 * time.Second}, DedupeTTL: 5 * time.Hour},
	}
	c.Delivery.Enqueue.Custody.ProviderProfiles[1] = deliverypg.ProviderProfile{Provider: "test-sender", PolicyVersion: 9}
	c.Delivery.Enqueue.ReceiptTracking = true
	if receiptBudget != nil {
		c.Delivery.Enqueue.Receipts = &deliverypg.ReceiptAuthenticationConfig{MaxBodyBytes: *receiptBudget, Profiles: []deliverypg.ReceiptKeyProfile{{TenantID: notificationRetryTestTenant, Provider: "test-sender", ProviderConfigVersion: 1, ActorID: "receipt-service", KeyID: "receipt-key", Key: [32]byte{0x41}, NotBefore: time.Unix(1700000000, 0).UTC(), NotAfter: time.Unix(1700003600, 0).UTC()}}}
	}
	stores, err := ComposeStores(c, deps)
	if err != nil {
		t.Fatal("construct stores", err)
	}
	t.Cleanup(func() {
		if err := stores.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	providers, err := ComposeProviders(stores)
	if err != nil {
		t.Fatal("construct providers", err)
	}
	workers, err := ComposeWorkers(stores, providers, workerConfig)
	if err != nil {
		t.Fatal("construct workers", err)
	}
	features, err := ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal("construct features", err)
	}
	serverConfig, _, _ := serverFixture(t)
	serverConfig.Profile = PostgresOnly
	serverConfig.Policies.Authorize = features.state.features.authorize
	serverConfig.HTTP.Network.TenantHosts[0].TenantID = notificationRetryTestTenant
	server, err := NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal("construct server", err)
	}
	return features, workers, stores, c, server
}
