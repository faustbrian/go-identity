package reference

import (
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
)

// Factor-management step-up proofs and their only consumer are selected
// together, and a retained removal history keeps the step-up history it
// extends.
func TestSecurityKeyRemovalSelectionIsPaired(t *testing.T) {
	stepUp := func(factorUpdate bool) *SecurityKeyStepUpConfiguration {
		return &SecurityKeyStepUpConfiguration{Native: mfapg.SecurityKeyActiveStepUpConfig{FactorUpdate: factorUpdate}}
	}
	removal := &SecurityKeyRemovalConfiguration{}
	for name, c := range map[string]StoreConfiguration{
		"no security keys":        {},
		"step-up without removal": {SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp(false)}},
		"paired":                  {SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp(true), Removal: removal}},
		"retained with step-up":   {SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp(false)}, RetainSecurityKeyRemovalHistory: true},
		"retained with retained":  {SecurityKeys: &SecurityKeyConfiguration{}, RetainSecurityKeyStepUpHistory: true, RetainSecurityKeyRemovalHistory: true},
	} {
		if err := validateSecurityKeyRemovalSelection(c); err != nil {
			t.Fatal("a paired removal selection was refused:", name, err)
		}
	}
	for name, c := range map[string]StoreConfiguration{
		"proofs without removal":   {SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp(true)}},
		"removal without proofs":   {SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp(false), Removal: removal}},
		"removal without step-up":  {SecurityKeys: &SecurityKeyConfiguration{Removal: removal}},
		"retained without keys":    {RetainSecurityKeyRemovalHistory: true},
		"retained without step-up": {SecurityKeys: &SecurityKeyConfiguration{}, RetainSecurityKeyRemovalHistory: true},
	} {
		if err := validateSecurityKeyRemovalSelection(c); err == nil {
			t.Fatal("an unpaired removal selection was accepted:", name)
		}
	}
	if service, err := composeSecurityKeyRemoval(StoreConfiguration{}, ReferenceDependencies{}, nil, nil); err != nil || service != nil {
		t.Fatal("an unselected removal acquired an owner", err)
	}
	selected := StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp(true), Removal: removal}}
	if service, err := composeSecurityKeyRemoval(selected, ReferenceDependencies{}, nil, nil); err == nil || service != nil {
		t.Fatal("a removal without its step-up owner was composed")
	}
	if state, err := composeMFAFactorUpdateHTTP(StoreConfiguration{HTTPMFAFactorUpdate: &HTTPMFAFactorUpdateConfiguration{SecurityKeyRemoval: true}}, ReferenceDependencies{}, nil, nil, nil); err == nil || state != nil {
		t.Fatal("the factor-update route selected security-key removal without its owner")
	}
}
