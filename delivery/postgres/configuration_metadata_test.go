package postgres

import (
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/delivery"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestConfigurationMetadataRetainsEveryPolicyAndDetachesSnapshots(t *testing.T) {
	first := delivery.Config{
		Attempts: 2, SenderTimeout: 3 * time.Second, SenderConcurrency: 4,
		BackoffCeilings: []time.Duration{0, time.Second}, DedupeTTL: 2 * time.Hour,
	}
	second := delivery.Config{
		Attempts: 3, SenderTimeout: 6 * time.Second, SenderConcurrency: 7,
		BackoffCeilings: []time.Duration{0, 2 * time.Second, 8 * time.Second}, DedupeTTL: 5 * time.Hour,
	}
	input := map[uint64]delivery.Config{9: second, 2: first}
	retained, err := prepareRetainedPolicies(&pgxpool.Pool{}, "test-deployment", input, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	owner := &EnqueueService{policies: retained}
	want := ConfigurationMetadata{Policies: []PolicyMetadata{
		{Version: 2, Attempts: 2, SenderTimeout: 3 * time.Second, SenderConcurrency: 4,
			BackoffCeilings: []time.Duration{0, time.Second}, DedupeTTL: 2 * time.Hour},
		{Version: 9, Attempts: 3, SenderTimeout: 6 * time.Second, SenderConcurrency: 7,
			BackoffCeilings: []time.Duration{0, 2 * time.Second, 8 * time.Second}, DedupeTTL: 5 * time.Hour},
	}}

	first.BackoffCeilings[1] = time.Minute
	delete(input, 9)
	input[7] = first
	got, ok := owner.ConfigurationMetadata()
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("metadata = %+v, %t; want %+v", got, ok, want)
	}

	got.Policies[0].BackoffCeilings[1] = time.Minute
	got.Policies[1].Attempts = 1
	got.Policies[0] = PolicyMetadata{}
	got, ok = owner.ConfigurationMetadata()
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("modified snapshot changed retained metadata: %+v, %t; want %+v", got, ok, want)
	}
}

func TestConfigurationMetadataReportsEffectiveOptionalReceiptBudget(t *testing.T) {
	retained, err := prepareRetainedPolicies(&pgxpool.Pool{}, "test-deployment", map[uint64]delivery.Config{1: delivery.DefaultConfig()}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		input   int
		enabled bool
		want    int
	}{
		{name: "tracking only", want: 0},
		{name: "normalized default", enabled: true, want: 16384},
		{name: "explicit budget", enabled: true, input: 4096, want: 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &EnqueueService{policies: retained, receiptTracking: true}
			if tc.enabled {
				now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				config := EnqueueConfig{
					StateTracking: true,
					Custody: ContributorConfig{Deployment: "test-deployment", ProviderProfiles: map[uint64]ProviderProfile{
						1: {Provider: "test-provider", PolicyVersion: 1},
					}},
					Receipts: &ReceiptAuthenticationConfig{MaxBodyBytes: tc.input, Profiles: []ReceiptKeyProfile{{
						TenantID: "test-tenant", Provider: "test-provider", ProviderConfigVersion: 1,
						ActorID: "test-actor", KeyID: "test-key", Key: [32]byte{1}, NotBefore: now, NotAfter: now.Add(time.Hour),
					}}},
				}
				auth, clock, err := receiptConfiguration(config)
				if err != nil {
					t.Fatal(err)
				}
				owner.receipts = &receiptExecutor{auth: auth, clock: clock}
				config.Receipts.MaxBodyBytes = 512
			}
			got, ok := owner.ConfigurationMetadata()
			if !ok || got.ProviderReceiptBytes != tc.want {
				t.Fatalf("effective receipt byte budget = %d, %t; want %d", got.ProviderReceiptBytes, ok, tc.want)
			}
		})
	}
}

func TestConfigurationMetadataAbsentOnInvalidOwner(t *testing.T) {
	for _, owner := range []*EnqueueService{nil, {}, {policies: &retainedPolicies{}}} {
		got, ok := owner.ConfigurationMetadata()
		if ok || !reflect.DeepEqual(got, ConfigurationMetadata{}) {
			t.Fatal("an absent configuration produced metadata")
		}
	}
}
