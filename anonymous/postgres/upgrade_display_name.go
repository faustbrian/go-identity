package anonymouspostgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// DisplayNameTransferConfig explicitly selects the single KeepSource display-
// name profile. SourceField must be the actual signin's admitted public system
// display-name attribute; SourceSchema and TargetSchema are the exact registered
// documents already owned by those identities. No replacement value, credential,
// identifier or application-resource transfer can be configured.
type DisplayNameTransferConfig struct {
	SourceSchema identity.AttributeSchema
	SourceField  string
	TargetSchema identity.AttributeSchema
}

type displayNameTransfer struct {
	domain *kernel.AnonymousUpgradeProfileDomain
	digest [32]byte
}

// This private scalar projection lives only inside original encrypted input.
type storedDisplayNameIntent kernel.AnonymousUpgradeProfileIntent
type storedDisplayNameSelection DisplayNameTransferConfig

// NewUpgradeServiceWithDisplayNameTransfer selects the existing atomic upgrade
// owner plus one public Kernel profile effect on its exact enlisted repository.
// Install collision history and the display-name expansion/validation suffixes
// first. The default constructor remains no-transfer. Construction performs no
// IO, migration, authentication or callbacks; pools and keys remain borrowed.
func NewUpgradeServiceWithDisplayNameTransfer(pool *database.Pool, c UpgradeConfig, keys *keyring.Provider, selection DisplayNameTransferConfig) (*UpgradeService, error) {
	s, err := NewUpgradeService(pool, c, keys)
	if err != nil {
		return nil, err
	}
	if selection.SourceSchema.Validate() != nil || selection.TargetSchema.Validate() != nil {
		return nil, anonymous.ErrInvalidInput
	}
	schemas := []identity.AttributeSchema{selection.SourceSchema}
	if selection.SourceSchema.ID == selection.TargetSchema.ID && selection.SourceSchema.Version == selection.TargetSchema.Version {
		a, ea := json.Marshal(selection.SourceSchema)
		b, eb := json.Marshal(selection.TargetSchema)
		if ea != nil || eb != nil || !bytes.Equal(a, b) {
			return nil, anonymous.ErrInvalidInput
		}
	} else {
		schemas = append(schemas, selection.TargetSchema)
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.Guest.Repository.MaximumDuration, AttributeSchemas: schemas})
	if err != nil {
		return nil, err
	}
	domain, err := kernel.NewAnonymousUpgradeProfileDomain(directory, kernel.AnonymousUpgradeProfileConfig{SourceSchema: kernel.ProfileSchemaRef{ID: selection.SourceSchema.ID, Version: selection.SourceSchema.Version}, SourceField: selection.SourceField, TargetSchema: kernel.ProfileSchemaRef{ID: selection.TargetSchema.ID, Version: selection.TargetSchema.Version}})
	if err != nil {
		return nil, err
	}
	disposal, err := kernel.NewAnonymousDisposalDomain(directory)
	if err != nil {
		return nil, err
	}
	frame, err := json.Marshal(struct {
		Domain    string
		Selection storedDisplayNameSelection
	}{"identity-anonymous-display-name-selection-v1", storedDisplayNameSelection(selection)})
	if err != nil {
		return nil, anonymous.ErrInvalidInput
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	s.guest.directory, s.guest.domain = directory, disposal
	s.display = &displayNameTransfer{domain: domain, digest: digest}
	// Keep the legacy base profile/AAD unchanged. Only a selected transfer's
	// request intent additionally commits this configuration; ordinary retained
	// requests and no-transfer recovery must survive selecting this factory.
	return s, nil
}

func transfersDisplayName(p anonymous.MergePlan) bool {
	for _, decision := range p.Conflicts {
		if decision.Field == "profile.display_name" && decision.Disposition == anonymous.KeepSource {
			return true
		}
	}
	return false
}

func supportedUpgradePlanWithDisplay(p anonymous.MergePlan, selected bool) bool {
	if len(p.Conflicts) > 4 {
		return false
	}
	for _, decision := range p.Conflicts {
		if decision.Disposition == anonymous.KeepSource && selected && decision.Field == "profile.display_name" {
			continue
		}
		if decision.Disposition != anonymous.KeepTarget {
			return false
		}
		switch decision.Field {
		case "profile.display_name", "identifier.email", "identifier.phone", "identifier.username":
		default:
			return false
		}
	}
	return true
}

func (s *UpgradeService) supportsUpgradePlan(p anonymous.MergePlan) bool {
	return supportedUpgradePlanWithDisplay(p, s.display != nil)
}

func validateDisplayNameIntent(command identity.Command, i kernel.AnonymousUpgradeProfileIntent) error {
	spec, ok := command.Feature()
	fields, err := kernel.AnonymousUpgradeProfileFields(i)
	if !ok || err != nil || spec.Binding != i.Binding {
		return anonymous.ErrInvalidInput
	}
	values := make(map[string]identity.FeatureValue, len(fields))
	for _, field := range spec.Fields {
		if strings.HasPrefix(field.Name, "anonymous.profile.") {
			values[field.Name] = field.Value
		}
	}
	if len(values) != len(fields) {
		return anonymous.ErrInvalidInput
	}
	for _, field := range fields {
		if !reflect.DeepEqual(values[field.Name], field.Value) {
			return anonymous.ErrInvalidInput
		}
	}
	return nil
}

func selectedDisplayNameOwner(owner kernel.AnonymousUpgradeContributor, command identity.Command, plan anonymous.MergePlan) bool {
	if !transfersDisplayName(plan) {
		return false
	}
	p, ok := owner.(kernel.AnonymousUpgradeProfileContributor)
	if !ok {
		return false
	}
	i, required, err := p.AnonymousUpgradeProfile(command)
	return err == nil && required && validateDisplayNameIntent(command, i) == nil
}

// AnonymousUpgradeProfile implements the public Kernel's optional pure native
// selection contract. The original typed merge plan and encrypted intent decide
// selection; request field names and a caller-supplied replacement name cannot.
func (p *upgradeExecution) AnonymousUpgradeProfile(command identity.Command) (kernel.AnonymousUpgradeProfileIntent, bool, error) {
	if p == nil || p.preparation == nil || p.command == (identity.Command{}) || command != p.command {
		return kernel.AnonymousUpgradeProfileIntent{}, false, anonymous.ErrInvalidInput
	}
	s := p.preparation
	if !transfersDisplayName(s.merge) {
		if s.input.Display != nil {
			return kernel.AnonymousUpgradeProfileIntent{}, false, anonymous.ErrInvalidInput
		}
		spec, _ := command.Feature()
		for _, field := range spec.Fields {
			if strings.HasPrefix(field.Name, "anonymous.profile.") {
				return kernel.AnonymousUpgradeProfileIntent{}, false, anonymous.ErrInvalidInput
			}
		}
		return kernel.AnonymousUpgradeProfileIntent{}, false, nil
	}
	if s.input.Display == nil {
		return kernel.AnonymousUpgradeProfileIntent{}, false, anonymous.ErrInvalidInput
	}
	i := kernel.AnonymousUpgradeProfileIntent(*s.input.Display)
	if i.Binding != s.input.Final.Binding || i.SourceVersion != s.input.Kernel.User.Version || validateDisplayNameIntent(command, i) != nil {
		return kernel.AnonymousUpgradeProfileIntent{}, false, anonymous.ErrInvalidInput
	}
	return i, true, nil
}

func (DisplayNameTransferConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("anonymouspostgres.DisplayNameTransferConfig(redacted)"))
}
func (DisplayNameTransferConfig) MarshalJSON() ([]byte, error) { return nil, anonymous.ErrDisclosure }
func (DisplayNameTransferConfig) MarshalText() ([]byte, error) { return nil, anonymous.ErrDisclosure }
