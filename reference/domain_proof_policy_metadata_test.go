package reference

import (
	"encoding/json"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestDomainProofPolicyMetadataReportsSelectedOwnerValues(t *testing.T) {
	for _, tc := range []struct {
		name                string
		evidence, challenge time.Duration
	}{
		{"independent lifetimes", 36 * time.Hour, 17 * time.Minute},
		{"minimum evidence maximum", 15 * time.Minute, 24 * time.Hour},
		{"maximum evidence maximum", 48 * time.Hour, 15 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use the retained configuration owners without initiating native proof
			// operations. Both policy values deliberately differ.
			domains := organization.DomainConfig{Version: 1, MaximumClaims: 4, EvidenceMaximumAge: tc.evidence}
			if err := domains.Validate(); err != nil {
				t.Fatal(err)
			}
			state := &storeState{features: &featureState{
				composed:     true,
				organization: &organizationState{permissionConfig: organization.Config{Domains: domains}},
				ssoDomainVerification: &ssoDomainVerificationState{scope: SSODomainVerificationConfiguration{
					ChallengeTTL: tc.challenge,
				}},
			}}
			features := FeatureSet{state: state}
			want := DomainProofPolicyMetadata{
				Method: sso.DomainProofDNS, EvidenceMaximumAge: tc.evidence, ChallengeTTL: tc.challenge,
			}
			metadata, present := features.DomainProofPolicyMetadata()
			if !present || metadata != want {
				t.Fatalf("domain proof metadata = %+v, present = %t, want %+v", metadata, present, want)
			}
			metadata.Method = sso.DomainProofHTTPS
			metadata.EvidenceMaximumAge, metadata.ChallengeTTL = time.Hour, time.Hour
			if next, present := features.DomainProofPolicyMetadata(); !present || next != want {
				t.Fatal("caller changed retained domain proof configuration")
			}
			state.mu.Lock()
			state.closed = true
			state.mu.Unlock()
			if stopped, present := features.DomainProofPolicyMetadata(); !present || stopped != want {
				t.Fatal("closing a graph changed retained configuration metadata")
			}
		})
	}
}

func TestDomainProofPolicyMetadataIsAbsentWithoutSelectedComposedOwners(t *testing.T) {
	org := &organizationState{permissionConfig: organization.Config{
		Domains: organization.DomainConfig{Version: 1, MaximumClaims: 4, EvidenceMaximumAge: time.Hour},
	}}
	native := &ssoDomainVerificationState{scope: SSODomainVerificationConfiguration{ChallengeTTL: time.Hour}}
	for _, features := range []FeatureSet{
		{},
		{state: &storeState{}},
		{state: &storeState{features: &featureState{organization: org, ssoDomainVerification: native}}},
		{state: &storeState{features: &featureState{composed: true}}},
		{state: &storeState{features: &featureState{composed: true, organization: org}}},
		{state: &storeState{features: &featureState{composed: true, ssoDomainVerification: native}}},
	} {
		if metadata, present := features.DomainProofPolicyMetadata(); present || metadata != (DomainProofPolicyMetadata{}) {
			t.Fatal("unselected or incomplete graph reported domain proof configuration")
		}
	}
}

func TestDomainProofPolicyMetadataContainsOnlyClosedScalarFields(t *testing.T) {
	features := FeatureSet{state: &storeState{features: &featureState{
		composed: true,
		organization: &organizationState{permissionConfig: organization.Config{
			Domains: organization.DomainConfig{Version: 1, MaximumClaims: 4, EvidenceMaximumAge: 2 * time.Hour},
		}},
		ssoDomainVerification: &ssoDomainVerificationState{scope: SSODomainVerificationConfiguration{
			ChallengeTTL: time.Hour,
		}},
	}}}
	metadata, present := features.DomainProofPolicyMetadata()
	if !present {
		t.Fatal("selected configuration metadata unavailable")
	}
	payload, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || len(fields) != 3 {
		t.Fatal("domain proof policy metadata must contain only the selected method and two policy durations")
	}
	for _, field := range []string{"Method", "EvidenceMaximumAge", "ChallengeTTL"} {
		if _, present := fields[field]; !present {
			t.Fatal("metadata omitted a projected field", field)
		}
	}
}
