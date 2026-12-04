package postgres

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
)

// UserAnonymizeConsumerManifestDigest returns the protocol-v1 identity of the
// exact ordered cleanup snapshot for an anonymization command. Every required
// owner must have a nonzero contract version and fingerprint. The digest does
// not grant access, check consumer availability, or acknowledge cleanup.
func UserAnonymizeConsumerManifestDigest(contracts map[string]StatusConsumerContract) ([32]byte, error) {
	snapshot, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256([]byte(snapshot)), nil
}

type userAnonymizeConsumer struct {
	ID          string `json:"consumer_id"`
	Version     uint32 `json:"contract_version"`
	Fingerprint string `json:"contract_fingerprint"`
}

func freezeUserAnonymizeConsumers(contracts map[string]StatusConsumerContract) (string, error) {
	ids := identity.UserAnonymizeConsumers()
	invalid := identity.InvalidInputError{Field: "user_anonymize_consumer_contracts"}
	if len(contracts) != len(ids) {
		return "", invalid
	}
	consumers := make([]userAnonymizeConsumer, 0, len(ids))
	for _, id := range ids {
		contract, ok := contracts[id]
		if !ok || contract.Version == 0 || contract.Fingerprint == ([32]byte{}) {
			return "", invalid
		}
		consumers = append(consumers, userAnonymizeConsumer{id, contract.Version, hex.EncodeToString(contract.Fingerprint[:])})
	}
	snapshot, err := json.Marshal(consumers)
	if err != nil {
		return "", identity.UnavailableError{}
	}
	return string(snapshot), nil
}
