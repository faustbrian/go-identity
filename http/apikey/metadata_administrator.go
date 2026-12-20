package apikeyhttp

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// AdministrativeMetadataFeatureConfig replaces the selected canonical Get/List
// routes with explicit administrator-to-user reads. It selects no mutation or
// organization route. The real bearer remains the actor; userID is a mandatory
// target query. Native exact target and configuration permission are required.
// Config borrows only Network, Sessions, SafeRate, Now and MaximumDuration.
type AdministrativeMetadataFeatureConfig struct {
	Config
	Metadata  apikey.AdministrativeMetadataService
	Get, List bool
}

// NewAdministrativeMetadataFeature selects only strict-bearer administrator
// metadata reads, without IO. Do not mount another feature for the same routes.
// Owners must remain alive, honor cancellation and support concurrent calls.
func NewAdministrativeMetadataFeature(c AdministrativeMetadataFeatureConfig) (identityhttp.Feature, error) {
	if !c.Get && !c.List || missing(c.Metadata) || !c.Sessions.Configured() || !c.SafeRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	var ops []identityhttp.OperationDescriptor
	for _, selected := range []struct {
		action string
		on     bool
	}{{"get", c.Get}, {"list", c.List}} {
		if !selected.on {
			continue
		}
		h, err := newSelectedMetadataHandler(c.Config, selected.action, network, decoder, false, c.Metadata)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/apikey", OperationID: "identity.apikey." + selected.action, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: maximumMetadataResponseBytes})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire, err = administrativeMetadataWire(selected.action, len(ops) == 0)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		ops = append(ops, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: ops})
}

func administrativeMetadataWire(action string, first bool) (*identityhttp.WireOperation, error) {
	out := metadataWire(action, first, false)
	var definition map[string]any
	if json.Unmarshal(out.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	parameters, ok := definition["parameters"].([]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	definition["parameters"] = append(parameters, map[string]any{"name": "userID", "in": "query", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}})
	definition["description"] = "Opt-in explicit administrator metadata read. Exactly one userID selects an active same-tenant target, never an actor. A real current password bearer must have native permission for that exact api-key-user target and stored configuration on every request. No organization selection, cookie fallback, key verification, debit, secret or mutation. Pagination positions bind actual administrator and target and grant no authority. Missing and unauthorized targets both deny; responses are bounded no-store stored metadata, not current effective authority."
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out.Definition = wire
	return out, nil
}

func (AdministrativeMetadataFeatureConfig) Format(s fmt.State, _ rune) {
	if _, err := io.WriteString(s, "apikeyhttp.AdministrativeMetadataFeatureConfig(redacted)"); err != nil {
		return
	}
}
func (AdministrativeMetadataFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (AdministrativeMetadataFeatureConfig) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
