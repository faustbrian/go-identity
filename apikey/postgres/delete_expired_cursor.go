package postgres

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

type expiryPosition struct {
	ConfigurationID string
	After           apikey.KeyID
	Cutoff          time.Time
}

type expiryCursorKeys struct {
	current  uint32
	retained map[uint32][32]byte
}

func (s *Service) expiryCursorKeys() expiryCursorKeys {
	c := s.config().Coordinator
	return expiryCursorKeys{current: c.CurrentFingerprintKeyVersion, retained: c.RetainedFingerprintKeys}
}

// Reuse the coordinator's retained-key lifetime, with a disjoint cryptographic
// domain. This authenticates only a scan position/cutoff, never administrator
// authority, and performs no provider/entropy work while Work holds row locks.
func expiryCursorMAC(key [32]byte, wire []byte) []byte {
	derivation := hmac.New(sha256.New, key[:])
	_, _ = derivation.Write([]byte("identity-apikey-expiry-cursor-key-v1\x00"))
	derived := derivation.Sum(nil)
	defer clear(derived)
	mac := hmac.New(sha256.New, derived)
	_, _ = mac.Write([]byte("identity-apikey-expiry-cursor-v1\x00"))
	_, _ = mac.Write(wire)
	return mac.Sum(nil)
}

// A cursor is only a scoped position, not authority. The native caller must
// authenticate/authorize every page and reject a cutoff after primary time.
func expiryCursorScope(tenant identity.TenantID, actor identity.UserID, profiles []apikey.Configuration, policyID string, policyVersion uint64) [32]byte {
	specs := make([]apikey.ConfigurationSpec, len(profiles))
	for i, profile := range profiles {
		specs[i] = profile.Spec()
	}
	wire, _ := json.Marshal(struct {
		Operation string
		Tenant    identity.TenantID
		Actor     identity.UserID
		Profiles  []apikey.ConfigurationSpec
		PolicyID  string
		Policy    uint64
	}{"identity.apikey.delete-expired", tenant, actor, specs, policyID, policyVersion})
	return sha256.Sum256(wire)
}

func encodeExpiryCursor(scope [32]byte, p expiryPosition, keys expiryCursorKeys) (string, error) {
	key, ok := keys.retained[keys.current]
	if !ok || keys.current == 0 || key == ([32]byte{}) || scope == ([32]byte{}) || !exactTime(p.Cutoff) || !scopeValidExpiryPosition(p) {
		return "", apikey.ErrInvalid
	}
	// Fixed-width scope/time and length-prefixed bounded IDs keep even two
	// maximum-width native IDs inside the public 512-byte cursor ceiling.
	wire := make([]byte, 47, 47+len(p.ConfigurationID)+len(p.After)+sha256.Size)
	wire[0] = 1
	binary.BigEndian.PutUint32(wire[1:5], keys.current)
	copy(wire[5:37], scope[:])
	if _, err := binary.Encode(wire[37:45], binary.BigEndian, p.Cutoff.UnixMicro()); err != nil {
		return "", apikey.ErrInvalid
	}
	// #nosec G115 -- scopeValidExpiryPosition bounds each ID to 128 bytes.
	wire[45], wire[46] = byte(len(p.ConfigurationID)), byte(len(p.After))
	wire = append(wire, p.ConfigurationID...)
	wire = append(wire, p.After...)
	wire = append(wire, expiryCursorMAC(key, wire)...)
	out := base64.RawURLEncoding.EncodeToString(wire)
	if len(out) > 512 {
		return "", apikey.ErrInvalid
	}
	return out, nil
}

func scopeValidExpiryPosition(p expiryPosition) bool {
	_, err := apikey.ParseKeyID(string(p.After))
	return scope(p.ConfigurationID) && err == nil
}

func decodeExpiryCursor(wire string, scope [32]byte, now time.Time, profiles []apikey.Configuration, keys expiryCursorKeys) (expiryPosition, error) {
	if len(wire) == 0 || len(wire) > 512 || scope == ([32]byte{}) || !exactTime(now) {
		return expiryPosition{}, apikey.ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(wire)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != wire {
		return expiryPosition{}, apikey.ErrInvalid
	}
	if len(raw) < 47+sha256.Size || raw[0] != 1 || [32]byte(raw[5:37]) != scope {
		return expiryPosition{}, apikey.ErrInvalid
	}
	key, ok := keys.retained[binary.BigEndian.Uint32(raw[1:5])]
	if !ok || key == ([32]byte{}) || !hmac.Equal(raw[len(raw)-sha256.Size:], expiryCursorMAC(key, raw[:len(raw)-sha256.Size])) {
		return expiryPosition{}, apikey.ErrInvalid
	}
	configurationLength, keyLength := int(raw[45]), int(raw[46])
	if len(raw) != 47+configurationLength+keyLength+sha256.Size {
		return expiryPosition{}, apikey.ErrInvalid
	}
	var micros int64
	if _, err := binary.Decode(raw[37:45], binary.BigEndian, &micros); err != nil {
		return expiryPosition{}, apikey.ErrInvalid
	}
	p := expiryPosition{ConfigurationID: string(raw[47 : 47+configurationLength]), After: apikey.KeyID(raw[47+configurationLength : len(raw)-sha256.Size]), Cutoff: time.UnixMicro(micros).UTC()}
	if !scopeValidExpiryPosition(p) || !exactTime(p.Cutoff) || p.Cutoff.After(now) || !slices.ContainsFunc(profiles, func(c apikey.Configuration) bool { return c.Spec().ID == p.ConfigurationID }) {
		return expiryPosition{}, apikey.ErrInvalid
	}
	return p, nil
}
