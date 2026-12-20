package reference

import (
	"reflect"
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestSCIMProtocolLimitsMetadataDistinguishesUnselectedProfiles(t *testing.T) {
	if got, present := (StoreSet{}).SCIMProtocolLimitsMetadata(); present || got != (SCIMProtocolLimitsMetadata{}) {
		t.Fatal("zero store handle reported a configuration")
	}
	for _, features := range []*featureState{nil, {}, {httpManagedSCIMRead: &managedSCIMReadState{}, httpManagedSCIMCreate: &managedSCIMCreateState{}}} {
		stores := StoreSet{state: &storeState{features: features}}
		if got, present := stores.SCIMProtocolLimitsMetadata(); !present || got != (SCIMProtocolLimitsMetadata{}) {
			t.Fatal("unselected ordinary resource or Bulk profile was reported as selected")
		}
	}
}

func TestSCIMProtocolLimitsMetadataProjectsDetachedManagedLimits(t *testing.T) {
	limits := scim.Limits{
		PageDefault: 13, PageMax: 57,
		FilterBytes: 7001, FilterTokens: 123, FilterDepth: 7, FilterNodes: 87, PathBytes: 333,
		ResourceDepth: 8, ResourceAttributes: 201, StringBytes: 4096, PatchOperations: 11,
		BodyBytes: 500_000, ResponseBytes: 900_000, SnapshotResources: 321, SnapshotBytes: 1_234_567,
		ErrorDetailBytes: 0,
	}
	selection := &managedSCIMUsersState{
		limits:          limits,
		list:            true,
		maxGroupMembers: 29,
		bulk: &managedSCIMBulkSelection{policy: scimpg.ManagedBulkPolicy{Group: scimpg.ManagedGroupBulkPolicy{
			MaximumMembers: 29,
			Request:        scim.BulkPolicy{MaxOperations: 23, MaxPayloadBytes: 100_000, MaxOperationBytes: 12_345},
			Response:       scim.BulkResponsePolicy{MaxBytes: 345_678, ErrorDetailBytes: 0},
		}}},
	}
	state := &storeState{features: &featureState{httpManagedSCIMUsers: selection}}
	stores := StoreSet{state: state}
	// These are the composed resource profile's immutable scalar limits, not
	// defaults, input to a request, or a test of the native SCIM service.
	want := SCIMProtocolLimitsMetadata{ManagedResources: &SCIMManagedProtocolLimitsMetadata{
		Limits: SCIMResourceLimitsMetadata{
			PageDefault: 13, PageMax: 57,
			FilterBytes: 7001, FilterTokens: 123, FilterDepth: 7, FilterNodes: 87, PathBytes: 333,
			ResourceDepth: 8, ResourceAttributes: 201, StringBytes: 4096, PatchOperations: 11,
			BodyBytes: 500_000, ResponseBytes: 900_000, SnapshotResources: 321, SnapshotBytes: 1_234_567,
			ErrorDetailBytes: 0,
		},
		GroupMembers: new(29),
		Bulk: &SCIMBulkLimitsMetadata{
			MaxOperations: 23, MaxPayloadBytes: 100_000, MaxOperationBytes: 12_345,
			MaxResponseBytes: 345_678, ErrorDetailBytes: 0,
		},
	}}
	got, present := stores.SCIMProtocolLimitsMetadata()
	if !present || !reflect.DeepEqual(got, want) {
		t.Fatalf("managed limits = %+v, present = %t, want %+v", got.ManagedResources, present, want.ManagedResources)
	}
	got.ManagedResources.Limits.PageMax = 1
	*got.ManagedResources.GroupMembers = 99
	got.ManagedResources.Bulk.MaxOperations = 99
	if next, present := stores.SCIMProtocolLimitsMetadata(); !present || !reflect.DeepEqual(next, want) {
		t.Fatal("editing a returned snapshot altered the retained resource or Bulk limits")
	}
	state.mu.Lock()
	state.closed = true
	state.mu.Unlock()
	if next, present := stores.SCIMProtocolLimitsMetadata(); !present || !reflect.DeepEqual(next, want) {
		t.Fatal("closing a graph changed its retained protocol metadata")
	}
}

func TestSCIMProtocolLimitsMetadataDistinguishesZeroGroupCapFromUnselected(t *testing.T) {
	limits := scim.DefaultLimits()
	for _, tc := range []struct {
		name     string
		selected managedSCIMUsersState
		want     *int
	}{
		{name: "users only", selected: managedSCIMUsersState{list: true}},
		{name: "empty groups only", selected: managedSCIMUsersState{getGroup: true}, want: new(0)},
		{name: "group list", selected: managedSCIMUsersState{listGroups: true, maxGroupMembers: 10}, want: new(10)},
		{name: "group creation", selected: managedSCIMUsersState{createGroup: true, maxGroupMembers: 20}, want: new(20)},
		{name: "group replace", selected: managedSCIMUsersState{replaceGroup: true, maxGroupMembers: 30}, want: new(30)},
		{name: "group patch", selected: managedSCIMUsersState{patchGroup: true, maxGroupMembers: 40}, want: new(40)},
		{name: "group delete", selected: managedSCIMUsersState{deleteGroup: true, maxGroupMembers: 50}, want: new(50)},
		{name: "group search", selected: managedSCIMUsersState{searchGroups: true, maxGroupMembers: 60}, want: new(60)},
		{name: "root search", selected: managedSCIMUsersState{searchRoot: true, maxGroupMembers: 70}, want: new(70)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.selected.limits = limits
			stores := StoreSet{state: &storeState{features: &featureState{httpManagedSCIMUsers: &tc.selected}}}
			got, present := stores.SCIMProtocolLimitsMetadata()
			if !present || got.ManagedResources == nil || got.ManagedResources.Bulk != nil {
				t.Fatal("resource selection or unselected Bulk did not remain distinct")
			}
			if !reflect.DeepEqual(got.ManagedResources.GroupMembers, tc.want) {
				t.Fatal("group cap did not retain its selected value or absence")
			}
		})
	}
}

func TestSCIMProtocolLimitsMetadataKeepsPreprovisionedBulkSeparate(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{
		httpManagedSCIMUsers: &managedSCIMUsersState{limits: scim.DefaultLimits(), list: true},
		scimBulk:             &scimBulkState{executor: &scimpg.BulkService{}},
	}}}
	got, present := stores.SCIMProtocolLimitsMetadata()
	if !present || got.ManagedResources == nil || got.PreprovisionedBulk == nil {
		t.Fatal("distinct resource and preprovisioned Bulk profiles were conflated")
	}
	if got.PreprovisionedBulk.DiscoveryPageMax != nil || got.PreprovisionedBulk.Bulk != nil {
		t.Fatal("unavailable preprovisioned Bulk metadata was synthesized from managed defaults")
	}
	if got.ManagedResources.Bulk != nil || got.ManagedResources.GroupMembers != nil {
		t.Fatal("preprovisioned Bulk selection leaked into managed resource limits")
	}
}

func TestSCIMProtocolLimitsMetadataProjectsPreprovisionedBulkPolicy(t *testing.T) {
	// BulkService exposes only these policy and discovery-page scalars. Exercise
	// their projection without constructing a credentialed native service.
	got := preprovisionedSCIMBulkLimitsMetadata(
		scim.BulkPolicy{MaxOperations: 19, MaxPayloadBytes: 42_000, MaxOperationBytes: 8_000},
		scim.BulkResponsePolicy{MaxBytes: 52_000, ErrorDetailBytes: 17},
		59,
	)
	want := SCIMPreprovisionedBulkLimitsMetadata{
		DiscoveryPageMax: new(59),
		Bulk:             &SCIMBulkLimitsMetadata{MaxOperations: 19, MaxPayloadBytes: 42_000, MaxOperationBytes: 8_000, MaxResponseBytes: 52_000, ErrorDetailBytes: 17},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("preprovisioned Bulk metadata = %+v, want %+v", got, want)
	}
}
