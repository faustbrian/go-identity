package apikeyhttp

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// AdministrativeRevocationFeatureConfig selects only canonical deletion of one
// explicit user-owned key by a real administrator. It cannot change the actor,
// owner or tenant. Config borrows only Network, Sessions, SecretRate, Now and
// MaximumDuration; the native port owns exact current policy and atomic effects.
type AdministrativeRevocationFeatureConfig struct {
	Config
	Revoker apikey.AdministrativeRevoker
}

// NewAdministrativeRevocationFeature selects POST /v1/apikey/delete with required
// userID, keyID and expectedVersion, one original Idempotency-Key and strict native
// password bearer. Mount it instead of another deletion feature. Construction
// performs no IO; borrowed owners must remain alive and support concurrent calls.
func NewAdministrativeRevocationFeature(c AdministrativeRevocationFeatureConfig) (identityhttp.Feature, error) {
	if missing(c.Revoker) || !c.Sessions.Configured() || !c.SecretRate.Configured() || c.Now == nil || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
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
	h, err := newSelectedMutationHandler(c.Config, "delete", network, decoder, false, c.Revoker)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/apikey", OperationID: "identity.apikey.delete", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: maximumResponseBytes})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire, err = administrativeRevocationWire()
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: []identityhttp.OperationDescriptor{op}})
}

func administrativeRevocationWire() (*identityhttp.WireOperation, error) {
	out := operationWire("delete", true, false)
	var definition map[string]any
	if json.Unmarshal(out.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	definition["description"] = "Opt-in exact USER administrator revocation under a server-selected modern or imported legacy profile. A real fresh password bearer remains the human actor; userID selects the same-tenant credential owner, which may be suspended. Native exact administrator target, configuration and original journal policy remain mandatory. Required original Idempotency-Key and expectedVersion bind one terminal deny-all transition; exact retries return only its original receipt and cannot repeat mutation. No caller-selected algorithm, owner transfer, organization selection, credential secret, issuance, quota debit or cache authority. Recovery userID is the target and actorID is the authenticated administrator. Shared keyed secret rate and trusted HTTPS host/client IP remain unchanged."
	definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"userID", "keyID", "expectedVersion"}, "properties": map[string]any{"userID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "keyID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "expectedVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0) - 1}}}}}}
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out.Definition = wire
	return out, nil
}

func (AdministrativeRevocationFeatureConfig) Format(s fmt.State, _ rune) {
	if _, err := io.WriteString(s, "apikeyhttp.AdministrativeRevocationFeatureConfig(redacted)"); err != nil {
		return
	}
}
func (AdministrativeRevocationFeatureConfig) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
func (AdministrativeRevocationFeatureConfig) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
