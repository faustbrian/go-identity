package hibp

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/faustbrian/go-identity/risk"
)

// ConfigurationBinding identifies the actual immutable settings of an owned
// Client. Only Client construction can issue a nonzero value. It is not proof
// of current configuration, authorization, successful screening or Client
// lifetime. The native configuration owner must authenticate current custody.
// Version is separate from the settings digest: relabeling cannot attest a
// material settings change. No candidate, password digest or provider data is
// read, retained or hashed here. Values are comparable and concurrent-safe.
type ConfigurationBinding struct {
	version           string
	digest            [32]byte
	maxCandidateBytes int
	maxWaiters        uint32
	issued            bool
}

// ConfigurationBinding returns immutable construction metadata without IO,
// callbacks or cache access. Closing the Client does not alter this metadata.
// A zero Client returns an invalid binding, not a configurable alternate profile.
func (c *Client) ConfigurationBinding() ConfigurationBinding {
	if c == nil || c.http == nil {
		return ConfigurationBinding{}
	}
	config := c.config // validated and copied by New; never mutable afterwards
	// This versioned, length-prefixed/big-endian encoding covers the fixed
	// protocol authority and every Config behavior. PolicyVersion remains a
	// separate binding, so a label-only change has the same settings digest.
	wire := []byte("identity.hibp.client-configuration.v1")
	for _, text := range []string{"https://api.pwnedpasswords.com/range/", config.UserAgent} {
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(text)))
		wire = append(wire, text...)
	}
	for _, flag := range []bool{config.AddPadding, config.DisableCache} {
		if flag {
			wire = append(wire, 1)
		} else {
			wire = append(wire, 0)
		}
	}
	for _, value := range []uint64{uint64(config.CacheEntries), uint64(config.CacheTTL), uint64(config.ResponseBytes), config.MaxBreachCount,
		uint64(config.OutboundConcurrency), uint64(config.Timeout), uint64(config.MaxWaiters), uint64(config.MaxCandidateBytes), uint64(config.CacheBytes)} {
		wire = binary.BigEndian.AppendUint64(wire, value)
	}
	return ConfigurationBinding{version: config.PolicyVersion, digest: sha256.Sum256(wire), maxCandidateBytes: config.MaxCandidateBytes, maxWaiters: config.MaxWaiters, issued: true}
}

// Valid reports issued immutable composition metadata, never current authority.
func (b ConfigurationBinding) Valid() bool { return b.issued }

// Version returns the original provider profile identifier, or empty when zero.
func (b ConfigurationBinding) Version() string { return b.version }

// Digest returns the canonical v1 settings digest, not a credential or candidate
// digest. Persist it only as native configuration custody, never screening data.
func (b ConfigurationBinding) Digest() [32]byte { return b.digest }

// MaxCandidateBytes returns the actual validated candidate bound. The selected
// native change profile uses it to reject a label-only transition.
func (b ConfigurationBinding) MaxCandidateBytes() int { return b.maxCandidateBytes }

// MaxWaiters returns the actual validated concurrent-call bound. A configured
// lifecycle consumer uses it to bound native admission before provider access.
func (b ConfigurationBinding) MaxWaiters() uint32 { return b.maxWaiters }

// Format hides deployment metadata during automatic diagnostic formatting.
func (ConfigurationBinding) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("hibp.ConfigurationBinding(redacted)"))
}

// MarshalJSON rejects implicit export of trusted composition metadata.
func (ConfigurationBinding) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

// MarshalText rejects implicit export of trusted composition metadata.
func (ConfigurationBinding) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
